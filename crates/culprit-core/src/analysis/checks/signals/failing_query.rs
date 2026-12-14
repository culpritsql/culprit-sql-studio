//! Declare statement-failure evidence and supply the engine policy registry.

use super::{Finding, log_lock_waits};
use crate::analysis::checks::context::CheckContext;
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::evidence::requirements::QueryMeasure;
use culprit_checks::failing_query::FailureDiagnosis;

check!(
    FailingQueryCheck: culprit_checks::failing_query::DECLARATION,
    kit = run,
    evidence = &[Evidence::Query(QueryMeasure::Failures)],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>) -> FailureDiagnosis<'_> {
    FailureDiagnosis::bind(source.policies(), log_lock_waits)
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source))
}
