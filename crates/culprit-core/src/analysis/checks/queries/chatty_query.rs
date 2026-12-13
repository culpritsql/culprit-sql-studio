//! Bind the admitted statement owner and wait policy for the round-trip diagnosis.

use super::{Category, CheckInfo, Finding, query_handle_of};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::Scan;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::chatty_query::ChattyDiagnosis;
use culprit_model::t;

const ID: &str = "chatty-query";

pub fn chatty_query_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.chatty_query.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.chatty_query),
        requires: vec![],
        description: t!("check.chatty_query.info.description"),
    }
}

check!(
    ChattyQueryCheck: chatty_query_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Work)],
);

pub(crate) fn bind<'a>(source: crate::ResolvedSnapshot<'a>, base: &culprit_model::SnapshotBase) -> ChattyDiagnosis<'a> {
    ChattyDiagnosis::bind(
        culprit_model::CheckId::parse(ID).expect("declared check ID"),
        crate::analysis::portable::scan_origin(source, base),
        source.plans(),
        query_handle_of,
        crate::native_spec(source.engine()).waits().history,
    )
}

fn run(source: crate::ResolvedSnapshot<'_>, scan: &Scan<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
mod tests;
