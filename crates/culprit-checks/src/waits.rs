//! Aggregate reported wait durations without assuming a missing duration is zero.

use std::collections::BTreeMap;

use culprit_model::waits::WaitClass;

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

#[cfg(test)]
mod tests {
    use super::*;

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
