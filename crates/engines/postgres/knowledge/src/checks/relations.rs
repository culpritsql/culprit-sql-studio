//! Table maintenance decisions. Callers qualify the source and pass only the measured inputs.

use culprit_model::{
    Severity,
    catalog::TableStat,
    finding::{Actionability, Category, Confidence},
    t,
};

use culprit_check_kit::{Verdict, Words};

const MILLION: f64 = 1_000_000.0;

#[derive(Clone, Copy)]
pub struct FreezeRisk {
    pub age: f64,
    pub observed_threshold: Option<f64>,
    pub severity: Severity,
}

pub fn xid_age(
    database_age: Option<f64>,
    oldest_table_age: Option<f64>,
    configured_age: Option<f64>,
) -> Option<FreezeRisk> {
    freeze_risk(database_age.or(oldest_table_age)?, configured_age, 500.0 * MILLION)
}

pub fn multixact_age(age: f64, configured_age: Option<f64>) -> Option<FreezeRisk> {
    freeze_risk(age, configured_age, 800.0 * MILLION)
}

fn freeze_risk(age: f64, configured_age: Option<f64>, default_trigger: f64) -> Option<FreezeRisk> {
    let configured_age = configured_age.filter(|v| v.is_finite() && *v > 0.0);
    let threshold =
        configured_age.map(|v| (v * 2.0).max(500.0 * MILLION)).unwrap_or(default_trigger).min(1_200.0 * MILLION);
    (age.is_finite() && age >= threshold).then_some(FreezeRisk {
        age,
        observed_threshold: configured_age.filter(|limit| age >= *limit),
        // The age is dangerous whatever the limit is. Before that a limit nobody read may be one it hasn't reached.
        severity: if age >= 1_200.0 * MILLION {
            Severity::High
        } else if configured_age.is_some() {
            Severity::Medium
        } else {
            Severity::Low
        },
    })
}

#[derive(Clone)]
pub struct DisabledAutovacuum<'a> {
    pub option: &'a str,
    pub toast: bool,
    pub verdict: Verdict,
}

pub fn disabled_autovacuum(table: &TableStat, backlog_already_reported: bool) -> Option<DisabledAutovacuum<'_>> {
    use crate::autovacuum::{VacuumTarget, disabled_options, measured_rows, options};
    let (target, option) = disabled_options(options(table))
        .find(|(target, _)| *target == VacuumTarget::Toast || !backlog_already_reported)?;
    let toast = target == VacuumTarget::Toast;
    let severe = measured_rows(table.dead_rows).is_some_and(|dead| dead >= 10_000.0)
        || measured_rows(table.rows).is_some_and(|rows| rows >= 100_000.0)
        || table.xid_age.is_some_and(|age| age >= 50.0 * MILLION);
    Some(DisabledAutovacuum {
        option,
        toast,
        verdict: Verdict {
            category: Category::Maintenance,
            severity: if severe { Severity::High } else { Severity::Medium },
            confidence: Confidence::High,
            actionability: Actionability::NeedsAttention,
        },
    })
}

impl DisabledAutovacuum<'_> {
    pub(crate) fn parameter(&self) -> &'static str {
        if self.toast { crate::autovacuum::TOAST_ENABLED } else { crate::autovacuum::MAIN_ENABLED }
    }

    pub fn words(&self, table: &TableStat) -> Words {
        let param = self.parameter();
        let name = table.qualified();
        let (title, summary) = if self.toast {
            (
                t!("check.dead_rows.disabled.title_toast", table = &table.name, param = param),
                t!("check.dead_rows.disabled.summary_toast", table = name, option = self.option, param = param),
            )
        } else {
            (
                t!("check.dead_rows.disabled.title", table = &table.name, param = param),
                t!(
                    "check.dead_rows.disabled.summary",
                    table = name,
                    option = self.option,
                    param = param,
                    name = &table.name
                ),
            )
        };
        Words { title, summary, ..Default::default() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freeze_verdicts_use_their_own_thresholds() {
        assert!(multixact_age(700.0 * MILLION, None).is_none());
        assert_eq!(multixact_age(800.0 * MILLION, None).unwrap().severity, Severity::Low);
        assert!(xid_age(Some(0.0), Some(1_300.0 * MILLION), None).is_none());
        assert_eq!(xid_age(None, Some(1_300.0 * MILLION), None).unwrap().severity, Severity::High);
    }
}
