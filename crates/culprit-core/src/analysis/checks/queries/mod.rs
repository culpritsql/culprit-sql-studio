//! Checks of statements: the heaviest ones and why, chatty ones, plan warnings and insights, plans that changed for
//! the worse, statements that got slower, runs that swing with their values, and spills to temporary files. What several of them share (how a slow log's time is named, the
//! statement's shape) is here; each check is a file of its own.

pub(crate) use crate::analysis::support::{
    check_query_plan, find_lock_holder_in, is_monitoring_query_in, log_lock_waits, query_handle, query_handle_of,
};
pub(crate) use crate::{Finding, QueryStat, SnapshotDraft as Snapshot};
pub(crate) use culprit_check_kit::lock_advice::LockHolder;
#[cfg(test)]
use culprit_model::Metric;
pub(crate) use culprit_model::finding::{Category, CheckInfo};
pub(crate) use culprit_model::{Capability, t};

pub(crate) mod chatty_query;
pub(crate) mod heavy_query;
pub(crate) mod parameter_sensitive;
pub(crate) mod plan_insights;
pub(crate) mod plan_warnings;
pub(crate) mod recorded_waits;
pub(crate) mod regression;
pub(crate) mod repeated_request;
pub(crate) mod temp_spill;
pub(crate) mod unstable_query;
#[cfg(test)]
mod words;

pub(crate) use crate::analysis::checks::mssql::plan_regression::PlanRegressionCheck;
pub(crate) use crate::analysis::checks::postgres::parallel_worker_shortfall::ParallelWorkerShortfallCheck;
pub(crate) use chatty_query::ChattyQueryCheck;
#[cfg(test)]
pub(crate) use heavy_query::heavy_query;
#[cfg(test)]
pub(crate) use heavy_query::slow_log_only;
pub(crate) use heavy_query::{HeavyQueryCheck, idle_kind_in, late_filter_rewrite_in, title_with_cost};
pub(crate) use parameter_sensitive::ParameterSensitiveCheck;
pub(crate) use plan_insights::{PlanInsightsCheck, rebuild_plan_insight};
pub(crate) use plan_warnings::PlanWarningsCheck;
pub(crate) use regression::RegressionCheck;
pub(crate) use temp_spill::TempSpillCheck;
pub(crate) use unstable_query::UnstableQueryCheck;

/// The checks this area registers (`crate::all()` runs every area's), in the order their findings tie.
pub(crate) const CHECKS: &[super::BuiltinCheck] = &[
    &crate::engines::sqlite::LOGGED_ERRORS_CHECK,
    &repeated_request::RepeatedRequestCheck,
    &HeavyQueryCheck,
    &crate::analysis::checks::yugabyte::internal_retries::InternalRetriesCheck,
    &ChattyQueryCheck,
    &PlanWarningsCheck,
    &PlanInsightsCheck,
    &PlanRegressionCheck,
    &RegressionCheck,
    &UnstableQueryCheck,
    &ParameterSensitiveCheck,
    &ParallelWorkerShortfallCheck,
    &TempSpillCheck,
];

/// The share of database time a statement is weighed by for being heavy, the one every surface states
/// ([`culprit_core::Workload::statement_share`]): over Culprit's scans where they measured it, higher or lower than its
/// share of the source's totals, otherwise its share of the workload.
pub(crate) fn heavy_share(snapshot: &Snapshot, q: &QueryStat) -> f64 {
    snapshot.workload.as_ref().map_or(0.0, |w| w.statement_share(q))
}

/// A statement's average run as a metric, named for what it is over: over Culprit's scans where they measured it, with
/// the totals' beside it where the two differ twofold (never for a recent entry, whose totals are those runs diluted);
/// otherwise its average. Every check that shows a statement's average beside its share says it this way.
#[cfg(test)]
pub(crate) fn average_metrics(snapshot: &Snapshot, q: &QueryStat) -> Vec<Metric> {
    culprit_checks::heavy_query::average_metrics(snapshot.workload.as_ref(), q)
}

/// What a workload's times add up to, in sentences: "database time", or "logged slow-run time" when the slow query log
/// keeps only runs over long_query_time.
#[cfg(test)]
pub(crate) fn time_noun(snapshot: &Snapshot) -> String {
    t!("queries.time_noun", of = if slow_log_only(snapshot) { "slow_log" } else { "database" })
}

#[cfg(test)]
mod tests {
    use super::{HeavyQueryCheck, PlanInsightsCheck, PlanWarningsCheck};
    use crate::analysis::{checks::KitCheck, portable::ScanInputs};

    #[test]
    fn statement_plan_diagnoses_refuse_reordered_rows_and_changed_plan_identities() {
        let snapshot: crate::SnapshotDraft =
            serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
        let inputs = ScanInputs::new(source).unwrap();
        let contributions = culprit_check_kit::Contributions::default();
        let scan = inputs.scan(&contributions).unwrap();
        let checks: [&dyn KitCheck; 3] = [&HeavyQueryCheck, &PlanWarningsCheck, &PlanInsightsCheck];
        for check in checks {
            check.run(source, &scan).expect("the original query and plan are admitted");
        }

        let mut reordered = snapshot.clone();
        let rows = &mut reordered.workload.as_mut().unwrap().queries;
        assert_ne!(rows[0].id, rows[1].id);
        rows.swap(0, 1);
        let mut replaced = snapshot.clone();
        let rows = &mut replaced.workload.as_mut().unwrap().queries;
        let query = rows.iter_mut().find(|row| row.plan.is_some()).unwrap();
        query.plan_id = Some("a-different-plan".into());
        for (case, changed) in [("reordered statements", reordered), ("replaced plan", replaced)] {
            let other = crate::ResolvedSnapshot::resolve(&changed, &roster).unwrap();
            let accepted = checks.iter().filter(|check| check.run(other, &scan).is_ok()).count();
            assert_eq!(accepted, 0, "{case} cannot borrow a position from the original scan");
        }
    }
}
