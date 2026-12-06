//! Bind the portable timeline-regression diagnosis to Core's registered check slot.

use crate::analysis::evidence::{QueryMeasure, Requirement as Evidence};
use crate::analysis::queries::time_noun;
use crate::analysis::support::{app_queries_in, query_handle_of};
use crate::{Finding, PlanVariant, SnapshotDraft as Snapshot};
use culprit_check_kit::Scan;
use culprit_checks::regression::{self as portable, PlanVariantTiming, RegressionDiagnosis};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{Result, t};

// bridge(core-cut): removed by the Core re-export sweep
pub(crate) use culprit_checks::regression::short_when;
#[cfg(test)]
pub(crate) use culprit_checks::regression::when_phrase;

impl PlanVariantTiming for PlanVariant {
    fn executions(&self) -> f64 {
        self.executions
    }

    fn mean_time_ms(&self) -> f64 {
        self.mean_time_ms
    }

    fn first_seen(&self) -> Option<&str> {
        self.first_seen.as_deref()
    }
}

pub fn regression_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: crate::CheckId::parse("regression").expect("declared check ID"),
        title: t!("check.regression.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.query_plans_or_regression),
        requires: vec![],
        description: t!("check.regression.info.description"),
    }
}

check!(
    RegressionCheck: regression_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Timeline)],
);

fn portable_query_handle(q: &culprit_model::workload::QueryStat) -> String {
    query_handle_of(q).words()
}

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &crate::SnapshotBase) -> RegressionDiagnosis {
    RegressionDiagnosis::bind(
        crate::CheckId::parse("regression").expect("declared check ID"),
        crate::analysis::portable::application_queries(source, base),
        portable_query_handle,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> Result<Vec<Finding>> {
    let diagnosis = bind(source, scan.base());
    culprit_check_kit::run_diagnosis(&diagnosis, scan).map(|findings| findings.into_iter().map(Finding::from).collect())
}

/// The step in `query`'s runs as a finding that takes its regression in says it, where this scan shows one.
pub(crate) fn regression_timeline_in(snapshot: &Snapshot, query: &str, access: crate::EngineAccess) -> Option<String> {
    let workload = snapshot.workload.as_ref()?;
    portable::regression_timeline_with(
        workload,
        snapshot.server.started_at.as_deref(),
        query,
        app_queries_in(snapshot, access),
        time_noun(snapshot),
    )
}
