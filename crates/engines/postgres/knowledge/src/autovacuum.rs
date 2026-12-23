//! PostgreSQL automatic maintenance. Table overrides take precedence over server settings.
use crate::settings::cohort::{PostgresConfigurationAdvice, PostgresSettingsAdviceLimit};
use culprit_model::catalog::{Setting, TableOptions, TableStat};

const SERVER_SCALE_ROWS: f64 = 10_000_000.0;
const MIN_CHURN_SHARE: f64 = 0.01;
const EXPENSIVE_SCALE: f64 = 0.2;
const TABLE_SCALE_ROWS: f64 = 5_000_000.0;
const BUSY_DEAD_ROWS: f64 = 100_000.0;
const BUSY_CHANGES: f64 = 250_000.0;
const HIGH_SCALE: f64 = 0.1;
const HIGH_TRIGGER: f64 = 500_000.0;
const MIN_BACKLOG: f64 = 10_000.0;
const BACKLOG_MARGIN: f64 = 2.0;
/// Printed by AUTOVACUUM_SCALE in the engine's static SQL vocabulary.
const PROPOSED_SCALE: f64 = 0.01;
/// Printed by VACUUM_SOONER and ENABLE_VACUUM_SOONER after a backlog.
const BACKLOG_SCALE: f64 = 0.02;
pub(crate) const SCALE_FACTOR: &str = "autovacuum_vacuum_scale_factor";
const THRESHOLD: &str = "autovacuum_vacuum_threshold";
const ANALYZE_SCALE_FACTOR: &str = "autovacuum_analyze_scale_factor";
const ANALYZE_THRESHOLD: &str = "autovacuum_analyze_threshold";
const DEFAULT_VACUUM_FACTOR: f64 = 0.2;
const DEFAULT_ANALYZE_FACTOR: f64 = 0.1;
const DEFAULT_THRESHOLD: f64 = 50.0;

pub(crate) const MAIN_ENABLED: &str = "autovacuum_enabled";
pub(crate) const TOAST_ENABLED: &str = "toast.autovacuum_enabled";

pub(crate) fn options(table: &TableStat) -> TableOptions<'_> {
    table.storage.as_ref().map(|storage| storage.parsed_options()).unwrap_or_default()
}

pub(crate) fn measured_rows(count: Option<f64>) -> Option<f64> {
    count.filter(|value| value.is_finite() && *value >= 0.0)
}

/// A single measured counter establishes a lower bound. Missing counters alone establish no churn.
fn measured_churn(table: &TableStat) -> Option<f64> {
    [table.updates, table.deletes].into_iter().filter_map(measured_rows).reduce(|total, value| total + value)
}

/// A measured backlog takes precedence over either scale recommendation. Both diagnoses use
/// this decision before selecting their own findings, including the bounded configuration list.
pub(crate) enum VacuumDecision {
    Backlog(VacuumBacklog),
    ServerScale { live: f64, trigger: f64 },
    TableScale { live: f64, dead: Option<f64>, trigger: f64, factor: f64 },
}

pub(crate) struct VacuumBacklog {
    pub live: f64,
    pub dead: f64,
    pub trigger: Option<f64>,
    /// Nobody read the server's trigger, or whether this table has its own. More dead rows may be meant to pile up.
    pub assumed: bool,
    pub adjustment: Option<VacuumAdjustment>,
}

pub(crate) enum VacuumAdjustment {
    Enable,
    LowerScale,
    EnableAndLowerScale,
}

/// Only a role-qualified server factor can claim a table for the configuration finding.
/// Table measurements and overrides remain useful when that cohort is missing.
#[derive(Clone, Copy)]
pub(crate) struct VacuumPolicy<'a> {
    observed: &'a [Setting],
    configuration: Option<&'a PostgresConfigurationAdvice>,
}

impl<'a> VacuumPolicy<'a> {
    pub(crate) fn new(observed: &'a [Setting], configuration: Option<&'a PostgresConfigurationAdvice>) -> Self {
        Self { observed, configuration }
    }

    pub(crate) fn active(self) -> bool {
        !self
            .configuration
            .is_some_and(|read| read.limitations.contains(&PostgresSettingsAdviceLimit::RecoveryMaintenanceInactive))
    }

    pub(crate) fn configured_scale(self) -> Option<&'a Setting> {
        let configured = self.configuration?.setting(SCALE_FACTOR)?;
        configured
            .value
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|factor| factor.is_finite() && *factor >= EXPENSIVE_SCALE)?;
        Some(configured)
    }

    fn server_setting(self, name: &str) -> Option<&'a Setting> {
        self.configuration.and_then(|read| read.setting(name)).or_else(|| Setting::named(self.observed, name))
    }

    pub(crate) fn assess(self, table: &TableStat) -> Option<VacuumDecision> {
        let live = measured_rows(table.rows)?;
        let dead = measured_rows(table.dead_rows);
        let maintenance = Autovacuum { options: options(table), policy: self };
        let trigger = maintenance.vacuum_trigger(live);
        // Between runs a busy table can reach its trigger. Twice that is a backlog.
        let limit = trigger.map_or(live * DEFAULT_VACUUM_FACTOR, |value| value * BACKLOG_MARGIN);
        if let Some(dead) = dead.filter(|rows| *rows >= MIN_BACKLOG && *rows >= limit) {
            return Some(VacuumDecision::Backlog(VacuumBacklog {
                live,
                dead,
                trigger,
                assumed: trigger.is_some()
                    && (table.storage.is_none() || !maintenance.sets(&[SCALE_FACTOR, THRESHOLD])),
                adjustment: maintenance.backlog_adjustment(live),
            }));
        }
        let trigger = trigger.filter(|current| maintenance.trigger_for_scale(live, PROPOSED_SCALE) < *current)?;
        let changes = measured_churn(table);
        if live >= SERVER_SCALE_ROWS
            && changes.is_some_and(|count| count >= live * MIN_CHURN_SHARE)
            && maintenance.options.number(SCALE_FACTOR).is_none()
            && self.configured_scale().is_some()
        {
            return Some(VacuumDecision::ServerScale { live, trigger });
        }
        let factor = maintenance.vacuum_scale();
        let busy =
            dead.is_some_and(|rows| rows >= BUSY_DEAD_ROWS) || changes.is_some_and(|count| count >= BUSY_CHANGES);
        (table.partition_of.is_none()
            && live >= TABLE_SCALE_ROWS
            && factor >= HIGH_SCALE
            && trigger >= HIGH_TRIGGER
            && busy)
            .then_some(VacuumDecision::TableScale { live, dead, trigger, factor })
    }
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

/// Whether `word` is a table's switch for autovacuum, or the option that turns it off.
pub fn is_switch(word: &str) -> bool {
    [MAIN_ENABLED, TOAST_ENABLED].contains(&word)
        || disabled_options(TableOptions::new(&[word.to_owned()])).next().is_some()
}

pub(crate) fn table_disabled(options: TableOptions<'_>) -> bool {
    disabled_options(options).any(|(target, _)| target == VacuumTarget::Main)
}

pub struct Autovacuum<'a> {
    options: TableOptions<'a>,
    policy: VacuumPolicy<'a>,
}

impl<'a> Autovacuum<'a> {
    pub fn new(options: TableOptions<'a>, settings: &'a [Setting]) -> Self {
        Self { options, policy: VacuumPolicy::new(settings, None) }
    }

    fn number(&self, name: &str) -> Option<f64> {
        self.options.number(name).or_else(|| self.policy.server_setting(name)?.value.trim().parse().ok())
    }

    /// Whether the table or its server says what these are.
    fn sets(&self, names: &[&str]) -> bool {
        names.iter().all(|name| self.number(name).is_some())
    }

    fn vacuum_scale(&self) -> f64 {
        self.number(SCALE_FACTOR).unwrap_or(DEFAULT_VACUUM_FACTOR)
    }

    fn server_enabled(&self) -> bool {
        self.policy
            .server_setting("autovacuum")
            .is_none_or(|setting| matches!(setting.value.trim(), "on" | "true" | "1"))
    }

    fn enabled(&self) -> bool {
        self.server_enabled() && !table_disabled(self.options)
    }

    fn vacuum_trigger(&self, live: f64) -> Option<f64> {
        if !self.enabled() {
            return None;
        }
        Some(self.trigger_for_scale(live, self.vacuum_scale()))
    }

    fn backlog_adjustment(&self, live: f64) -> Option<VacuumAdjustment> {
        if !self.server_enabled() {
            return None;
        }
        let sooner = self.trigger_for_scale(live, BACKLOG_SCALE) < self.trigger_for_scale(live, self.vacuum_scale());
        match (table_disabled(self.options), sooner) {
            (true, true) => Some(VacuumAdjustment::EnableAndLowerScale),
            (true, false) => Some(VacuumAdjustment::Enable),
            (false, true) => Some(VacuumAdjustment::LowerScale),
            (false, false) => None,
        }
    }

    fn trigger_for_scale(&self, live: f64, scale: f64) -> f64 {
        let base = self.number(THRESHOLD).unwrap_or(DEFAULT_THRESHOLD);
        let trigger = base + scale * live;
        let maximum = self.number("autovacuum_vacuum_max_threshold").filter(|maximum| *maximum >= 0.0);
        maximum.map_or(trigger, |cap| trigger.min(cap))
    }

    pub fn analyze_trigger(&self, live: f64) -> Option<f64> {
        if !self.enabled() {
            return None;
        }
        let base = self.number(ANALYZE_THRESHOLD).unwrap_or(DEFAULT_THRESHOLD);
        let factor = self.number(ANALYZE_SCALE_FACTOR).unwrap_or(DEFAULT_ANALYZE_FACTOR);
        Some(base + factor * live)
    }

    /// The analyze trigger is PostgreSQL's default, because nobody read the server's.
    pub fn assumes_analyze_trigger(&self) -> bool {
        self.enabled() && !self.sets(&[ANALYZE_SCALE_FACTOR, ANALYZE_THRESHOLD])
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
        let read = PostgresConfigurationAdvice { settings: vec![setting(SCALE_FACTOR, "0.2")], limitations: vec![] };
        let policy = VacuumPolicy::new(&[], Some(&read));
        let covered = |table: &TableStat| matches!(policy.assess(table), Some(VacuumDecision::ServerScale { .. }));
        let mut table: TableStat = serde_json::from_value(serde_json::json!({
            "schema":"shop", "name":"orders", "has_primary_key":true, "rows":10_000_000.0
        }))
        .unwrap();
        assert!(!covered(&table));
        table.updates = Some(100_000.0);
        assert!(covered(&table));
        table.updates = Some(99_999.0);
        assert!(!covered(&table));
        table.deletes = Some(1.0);
        assert!(covered(&table));
        for setting in ["autovacuum_enabled=0", " autovacuum_vacuum_scale_factor=0.1"] {
            table.storage =
                Some(culprit_model::catalog::TableStorage { options: vec![setting.into()], ..Default::default() });
            assert!(!covered(&table));
        }
    }

    #[test]
    fn a_measured_backlog_owns_even_a_busy_table_and_only_changes_an_effective_setting() {
        let mut table: TableStat = serde_json::from_value(serde_json::json!({
            "schema":"shop","name":"orders","has_primary_key":true,
            "rows":20_000_000.0,"updates":2_000_000.0,"dead_rows":9_000_000.0
        }))
        .unwrap();
        let mut read =
            PostgresConfigurationAdvice { settings: vec![setting(SCALE_FACTOR, "0.2")], limitations: vec![] };
        let adjustment = |table: &TableStat, read: &PostgresConfigurationAdvice| {
            let Some(VacuumDecision::Backlog(backlog)) = VacuumPolicy::new(&[], Some(read)).assess(table) else {
                panic!("expected a measured backlog")
            };
            backlog.adjustment
        };
        assert!(matches!(adjustment(&table, &read), Some(VacuumAdjustment::LowerScale)));
        read.settings.push(setting("autovacuum_vacuum_max_threshold", "300000"));
        // A 0.01 proposal would change the threshold but the backlog's 0.02 would not.
        assert!(adjustment(&table, &read).is_none());
        table.storage.get_or_insert_default().options = vec!["autovacuum_enabled=off".into()];
        assert!(matches!(adjustment(&table, &read), Some(VacuumAdjustment::Enable)));
        read.settings.push(setting("autovacuum", "off"));
        assert!(adjustment(&table, &read).is_none());
    }

    #[test]
    fn an_absent_or_unqualified_cohort_does_not_claim_table_scale_advice() {
        let table = serde_json::from_value(serde_json::json!({
            "schema":"shop","name":"orders","has_primary_key":true,"rows":20_000_000.0,"updates":2_000_000.0
        }))
        .unwrap();
        let display = [setting(SCALE_FACTOR, "0.2")];
        let read = PostgresConfigurationAdvice {
            settings: vec![],
            limitations: vec![PostgresSettingsAdviceLimit::UnqualifiedAcquisition],
        };
        for policy in [VacuumPolicy::new(&[], None), VacuumPolicy::new(&display, Some(&read))] {
            assert!(matches!(policy.assess(&table), Some(VacuumDecision::TableScale { .. })));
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
