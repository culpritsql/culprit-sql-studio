//! Bind the portable timeline-regression diagnosis to Core's registered check slot.

use crate::analysis::evidence::Requirement as Evidence;
use crate::analysis::support::query_handle_of;
use crate::{Finding, PlanVariant};
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::regression::{PlanVariantTiming, RegressionDiagnosis};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{Result, t};

#[cfg(test)]
pub(crate) use culprit_checks::regression::{short_when, when_phrase};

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
        id: culprit_model::CheckId::parse("regression").expect("declared check ID"),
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

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &culprit_model::SnapshotBase) -> RegressionDiagnosis {
    RegressionDiagnosis::bind(
        culprit_model::CheckId::parse("regression").expect("declared check ID"),
        crate::analysis::portable::application_queries(source, base),
        portable_query_handle,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> Result<Vec<Finding>> {
    let diagnosis = bind(source, scan.base());
    culprit_check_kit::run_diagnosis(&diagnosis, scan).map(|findings| findings.into_iter().map(Finding::from).collect())
}
