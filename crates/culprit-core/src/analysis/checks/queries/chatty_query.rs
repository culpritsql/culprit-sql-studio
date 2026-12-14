//! Bind the admitted statement owner and wait policy for the round-trip diagnosis.

use super::{CheckInfo, Finding};
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::chatty_query::ChattyDiagnosis;
use culprit_model::t;

pub fn chatty_query_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    culprit_checks::chatty_query::DECLARATION.info(
        engines.roster().engines(),
        t!("check.chatty_query.info.title"),
        t!("check.chatty_query.info.description"),
    )
}

check!(
    ChattyQueryCheck: chatty_query_info,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Work)],
);

pub(crate) fn bind<'a>(source: crate::ResolvedSnapshot<'a>, base: &culprit_model::SnapshotBase) -> ChattyDiagnosis<'a> {
    ChattyDiagnosis::bind(
        crate::analysis::portable::scan_origin(source, base),
        source.plans(),
        crate::native_spec(source.engine()).waits().history,
    )
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source, context.base()))
}

#[cfg(test)]
mod tests;
