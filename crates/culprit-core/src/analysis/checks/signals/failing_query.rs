//! Bind native error classifications and advice to admitted application statements.

use super::{Category, CheckInfo, Finding, log_lock_waits, query_handle_of, t};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_check_kit::{Contributed, Scan};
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

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>, base: &culprit_model::SnapshotBase) -> FailureDiagnosis {
    let snapshot = source.wire();
    let profile = source.engine().spec();
    let queries = crate::analysis::portable::application_query_positions(source)
        .into_iter()
        .map(|position| {
            let error = snapshot.queries()[position].costs.as_ref().and_then(|costs| costs.top_error.as_deref());
            let native = culprit_mysql_knowledge::failure_advice::classify(profile, error);
            (position, native)
        })
        .collect();
    FailureDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        Contributed::new(crate::analysis::portable::scan_origin(source, base), queries),
        culprit_mssql::error_capture::capture_errors,
        log_lock_waits,
        culprit_mysql_knowledge::failure_advice::word,
        query_handle_of,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}
