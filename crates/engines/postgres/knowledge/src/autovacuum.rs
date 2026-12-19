//! PostgreSQL automatic maintenance. Table overrides take precedence over server settings.
use culprit_model::catalog::{Setting, TableOptions, TableStat};

const LARGE_TABLE_ROWS: f64 = 10_000_000.0;
const MIN_CHURN_SHARE: f64 = 0.01;
const EXPENSIVE_SCALE: f64 = 0.2;
/// Printed by AUTOVACUUM_SCALE in the engine's static SQL vocabulary.
const PROPOSED_SCALE: f64 = 0.01;
pub(crate) const SCALE_FACTOR: &str = "autovacuum_vacuum_scale_factor";
const DEFAULT_VACUUM_FACTOR: f64 = 0.2;
const DEFAULT_ANALYZE_FACTOR: f64 = 0.1;
const DEFAULT_THRESHOLD: f64 = 50.0;

pub(crate) const MAIN_ENABLED: &str = "autovacuum_enabled";
pub(crate) const TOAST_ENABLED: &str = "toast.autovacuum_enabled";

pub(crate) fn options(table: &TableStat) -> TableOptions<'_> {
    table.storage.as_ref().map(|storage| storage.parsed_options()).unwrap_or_default()
}

/// A single measured counter establishes a lower bound. Missing counters alone establish no churn.
pub(crate) fn measured_churn(table: &TableStat) -> Option<f64> {
    [table.updates, table.deletes]
        .into_iter()
        .flatten()
        .filter(|value| value.is_finite() && *value >= 0.0)
        .reduce(|total, value| total + value)
}

/// The configuration finding covers busy tables inheriting a costly server scale.
/// A matching table must not also receive its own scale-factor finding.
pub(crate) fn server_scale_applies(table: &TableStat, factor: Option<f64>) -> bool {
    let Some(rows) = table.rows.filter(|rows| rows.is_finite() && *rows >= LARGE_TABLE_ROWS) else {
        return false;
    };
    let options = options(table);
    factor.is_some_and(|value| value.is_finite() && value >= EXPENSIVE_SCALE)
        && measured_churn(table).is_some_and(|count| count >= rows * MIN_CHURN_SHARE)
        && options.number(SCALE_FACTOR).is_none()
        && !table_disabled(options)
}

/// The original evidence and target stay together even when the table overrides both switches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VacuumTarget {
    Main,
    Toast,
}

pub(crate) fn disabled_options(options: TableOptions<'_>) -> impl Iterator<Item = (VacuumTarget, &str)> {
    options.parameters().filter_map(|option| {
        let target = if option.name.eq_ignore_ascii_case(MAIN_ENABLED) {
            VacuumTarget::Main
        } else if option.name.eq_ignore_ascii_case(TOAST_ENABLED) {
            VacuumTarget::Toast
        } else {
            return None;
        };
        ["false", "off", "no", "0"]
            .iter()
            .any(|value| option.value.eq_ignore_ascii_case(value))
            .then_some((target, option.raw))
    })
}

pub(crate) fn table_disabled(options: TableOptions<'_>) -> bool {
    disabled_options(options).any(|(target, _)| target == VacuumTarget::Main)
}

pub struct Autovacuum<'a> {
    options: TableOptions<'a>,
    settings: &'a [Setting],
}

impl<'a> Autovacuum<'a> {
    pub fn new(options: TableOptions<'a>, settings: &'a [Setting]) -> Self {
        Self { options, settings }
    }

    fn number(&self, name: &str) -> Option<f64> {
        self.options.number(name).or_else(|| Setting::named(self.settings, name)?.value.trim().parse().ok())
    }

    pub(crate) fn vacuum_scale(&self) -> f64 {
        self.number(SCALE_FACTOR).unwrap_or(DEFAULT_VACUUM_FACTOR)
    }

    fn enabled(&self) -> bool {
        !table_disabled(self.options)
            && Setting::named(self.settings, "autovacuum")
                .is_none_or(|setting| matches!(setting.value.trim(), "on" | "true" | "1"))
    }

    pub(crate) fn vacuum_trigger(&self, live: f64) -> Option<f64> {
        if !self.enabled() {
            return None;
        }
        Some(self.trigger_for_scale(live, self.vacuum_scale()))
    }

    /// The current threshold is relevant to scale advice only when the proposed change would lower it.
    pub(crate) fn reducible_trigger(&self, live: f64) -> Option<f64> {
        self.vacuum_trigger(live).filter(|current| self.trigger_for_scale(live, PROPOSED_SCALE) < *current)
    }

    fn trigger_for_scale(&self, live: f64, scale: f64) -> f64 {
        let base = self.number("autovacuum_vacuum_threshold").unwrap_or(DEFAULT_THRESHOLD);
        let trigger = base + scale * live;
        let maximum = self.number("autovacuum_vacuum_max_threshold").filter(|maximum| *maximum >= 0.0);
        maximum.map_or(trigger, |cap| trigger.min(cap))
    }

    pub fn analyze_trigger(&self, live: f64) -> Option<f64> {
        if !self.enabled() {
            return None;
        }
        let base = self.number("autovacuum_analyze_threshold").unwrap_or(DEFAULT_THRESHOLD);
        let factor = self.number("autovacuum_analyze_scale_factor").unwrap_or(DEFAULT_ANALYZE_FACTOR);
        Some(base + factor * live)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setting(name: &str, value: &str) -> Setting {
        Setting { name: name.into(), value: value.into(), default_value: None, scope: String::new() }
    }

    #[test]
    fn configuration_covers_busy_tables_only_while_they_follow_the_server() {
        let mut table: TableStat = serde_json::from_value(serde_json::json!({
            "schema":"shop", "name":"orders", "has_primary_key":true, "rows":10_000_000.0
        }))
        .unwrap();
        assert!(!server_scale_applies(&table, None));
        assert!(!server_scale_applies(&table, Some(0.2)));
        table.updates = Some(100_000.0);
        assert!(server_scale_applies(&table, Some(0.2)));
        table.updates = Some(99_999.0);
        assert!(!server_scale_applies(&table, Some(0.2)));
        table.deletes = Some(1.0);
        assert!(server_scale_applies(&table, Some(0.2)));
        for setting in ["autovacuum_enabled=0", " autovacuum_vacuum_scale_factor=0.1"] {
            table.storage =
                Some(culprit_model::catalog::TableStorage { options: vec![setting.into()], ..Default::default() });
            assert!(!server_scale_applies(&table, Some(0.2)));
        }
    }

    #[test]
    fn a_backlog_covers_the_heap_switch_but_keeps_the_toast_evidence() {
        let table: TableStat = serde_json::from_value(serde_json::json!({
            "schema":"shop", "name":"orders","has_primary_key":true,
            "storage":{"options":["autovacuum_enabled=0"," TOAST.autovacuum_enabled = False "]}
        }))
        .unwrap();
        let heap = crate::checks::disabled_autovacuum(&table, false).unwrap();
        assert!(!heap.toast);
        assert_eq!(heap.option, "autovacuum_enabled=0");
        let toast = crate::checks::disabled_autovacuum(&table, true).unwrap();
        assert!(toast.toast);
        assert_eq!(toast.option, " TOAST.autovacuum_enabled = False ");
    }

    #[test]
    fn threshold_overrides_and_caps_apply_only_to_their_own_task() {
        let settings = [
            setting("autovacuum_vacuum_threshold", "10"),
            setting("autovacuum_vacuum_max_threshold", "12"),
            setting("autovacuum_analyze_scale_factor", "0.5"),
        ];
        let inherited = Autovacuum::new(TableOptions::default(), &settings);
        assert_eq!(inherited.vacuum_trigger(100.0), Some(12.0));
        assert_eq!(inherited.analyze_trigger(100.0), Some(100.0));
        let local = [
            "autovacuum_vacuum_max_threshold=-1",
            "AUTOVACUUM_VACUUM_SCALE_FACTOR = 0.25",
            "autovacuum_analyze_threshold=3",
            "autovacuum_analyze_scale_factor=invalid",
        ]
        .map(String::from);
        let changed = Autovacuum::new(TableOptions::new(&local), &settings);
        assert_eq!(changed.vacuum_trigger(100.0), Some(35.0));
        assert_eq!(changed.analyze_trigger(100.0), Some(53.0));
    }

    #[test]
    fn main_and_toast_disablement_are_independent_and_preserve_the_recorded_option() {
        let local = [" TOAST.Autovacuum_Enabled = NO ", "Autovacuum_enabled = oFf"].map(String::from);
        let toast = Autovacuum::new(TableOptions::new(&local[..1]), &[]);
        assert_eq!(toast.vacuum_trigger(100.0), Some(70.0));
        assert_eq!(toast.analyze_trigger(100.0), Some(60.0));
        let options = TableOptions::new(&local);
        assert_eq!(
            disabled_options(options).collect::<Vec<_>>(),
            [(VacuumTarget::Toast, local[0].as_str()), (VacuumTarget::Main, local[1].as_str()),]
        );
        let both = Autovacuum::new(options, &[]);
        assert_eq!(both.vacuum_trigger(100.0), None);
        assert_eq!(both.analyze_trigger(100.0), None);
    }

    #[test]
    fn table_switch_cannot_override_a_disabled_server() {
        let local = ["autovacuum_enabled=on".to_owned()];
        let settings = [setting("autovacuum", "off")];
        let maintenance = Autovacuum::new(TableOptions::new(&local), &settings);
        assert_eq!(maintenance.vacuum_trigger(100.0), None);
        assert_eq!(maintenance.analyze_trigger(100.0), None);
    }
}
