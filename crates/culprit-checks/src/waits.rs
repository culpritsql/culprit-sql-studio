//! Aggregate reported wait durations without assuming a missing duration is zero.

use std::collections::BTreeMap;

use culprit_model::Profile;
use culprit_model::wait_categories::category_info_in;
use culprit_model::waits::{NamedWait, RecordedWait, WaitClass, WaitSampleCategory, compare_wait_duration};

pub type CategoryTotals = BTreeMap<WaitClass, (f64, BTreeMap<String, f64>)>;

pub struct WaitTotals {
    pub categories: CategoryTotals,
    pub measured: f64,
    pub total: Option<f64>,
}

pub fn wait_totals<'a>(rows: impl Iterator<Item = (Option<f64>, WaitClass, Option<&'a str>)>) -> WaitTotals {
    let mut categories = CategoryTotals::new();
    let mut all_measured = true;
    for (duration, key, native) in rows {
        let Some(ms) = duration else {
            all_measured = false;
            continue;
        };
        let (total, types) = categories.entry(key).or_default();
        *total += ms;
        if let Some(native) = native {
            *types.entry(native.to_owned()).or_default() += ms;
        }
    }
    let measured: f64 = categories.values().map(|(ms, _)| ms).sum();
    let total = (!categories.is_empty() && all_measured && measured.is_finite()).then_some(measured);
    WaitTotals { categories, measured, total }
}

/// A live sample's rows as one entry per class, longest first. Several rows can share a class: YugabyteDB samples each
/// wait event on its own.
pub fn sample_categories(rows: &[NamedWait], profile: &Profile) -> Vec<WaitSampleCategory> {
    let class = |row: &NamedWait| row.class().unwrap_or(WaitClass::Other);
    let WaitTotals { categories: totals, measured, .. } =
        wait_totals(rows.iter().map(|row| (row.measured_wait_ms(), class(row), row.wait_type.as_deref())));
    let mut categories = BTreeMap::new();
    for row in rows {
        categories.entry(class(row)).or_insert_with_key(|&key| {
            let timed = totals.get(&key);
            WaitSampleCategory {
                key,
                label: category_info_in(key, profile).0,
                wait_ms: timed.map(|(ms, _)| *ms),
                share: timed.map(|(ms, _)| if measured > 0.0 { ms / measured } else { 0.0 }),
                top_wait: match timed {
                    Some((_, types)) => types.iter().max_by(|a, b| a.1.total_cmp(b.1)).map(|(name, _)| name.clone()),
                    None => row.wait_type.clone(),
                },
            }
        });
    }
    let mut categories: Vec<_> = categories.into_values().collect();
    categories.sort_by(|a, b| compare_wait_duration(b.wait_ms, a.wait_ms));
    categories
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(category: &str, wait_type: &str, wait_ms: Option<f64>) -> NamedWait {
        NamedWait {
            mechanism: None,
            category: category.into(),
            wait_type: Some(wait_type.into()),
            wait_ms,
            tasks: None,
        }
    }

    #[test]
    fn a_live_sample_has_one_entry_for_each_class() {
        let engine = culprit_check_kit::test_support::profile::engine();
        let rows = [
            row("RPC", "CatalogRead", Some(20.0)),
            row("Workers", "THREADPOOL", Some(30.0)),
            row("Log Rate Governor", "Not a class name", Some(10.0)),
            row("Lock", "Untimed", None),
            row("RPC", "TableWrite", Some(40.0)),
            row("Sleep", "Unclassified", Some(0.0)),
        ];
        let sampled: Vec<_> = sample_categories(&rows, engine.spec())
            .into_iter()
            .map(|row| (row.key, row.wait_ms, row.share, row.top_wait.unwrap()))
            .collect();
        assert_eq!(
            sampled,
            [
                (WaitClass::Rpc, Some(60.0), Some(0.6), "TableWrite".to_owned()),
                (WaitClass::Workers, Some(30.0), Some(0.3), "THREADPOOL".to_owned()),
                (WaitClass::LogGovernance, Some(10.0), Some(0.1), "Not a class name".to_owned()),
                (WaitClass::Other, Some(0.0), Some(0.0), "Unclassified".to_owned()),
                (WaitClass::Lock, None, None, "Untimed".to_owned()),
            ]
        );
    }

    #[test]
    fn unknown_waits_are_neither_a_measured_zero_nor_a_complete_total() {
        let missing = (None, WaitClass::Network, Some("sample"));
        let zero = (Some(0.0), WaitClass::Network, Some("sample"));
        let positive = (Some(50.0), WaitClass::Network, Some("sample"));

        assert_eq!(wait_totals(std::iter::empty()).total, None);
        assert_eq!(wait_totals([zero].into_iter()).total, Some(0.0));
        assert_eq!(wait_totals([missing].into_iter()).total, None);
        let partial = wait_totals([missing, positive].into_iter());
        assert_eq!(partial.total, None);
        assert_eq!(partial.measured, 50.0);
        assert_eq!(partial.categories[&WaitClass::Network].1["sample"], 50.0);
    }
}
