//! Register the portable check of how long the statements of a day waited for each other.

use super::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_checks::contention_share::ContentionShareDiagnosis;

check!(ContentionShareCheck: culprit_checks::contention_share::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&ContentionShareDiagnosis)
}
