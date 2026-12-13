//! Declare statement-failure evidence and supply the engine policy registry.

use super::{Category, CheckInfo, Finding, log_lock_waits, query_handle_of, t};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::failing_query::FailureDiagnosis;

const ID: &str = "failing-query";

pub fn failing_query_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.failing_query.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.failing_query),
        requires: vec![],
        description: t!("check.failing_query.info.description"),
    }
}

check!(
    FailingQueryCheck: failing_query_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Failures)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>) -> FailureDiagnosis<'_> {
    FailureDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        source.policies(),
        log_lock_waits,
        query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source))
}
