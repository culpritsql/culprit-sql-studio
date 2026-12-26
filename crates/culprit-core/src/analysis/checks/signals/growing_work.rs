//! Register the portable check of work that takes more time from week to week.

use super::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_checks::growing_work::GrowingWorkDiagnosis;

check!(GrowingWorkCheck: culprit_checks::growing_work::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&GrowingWorkDiagnosis)
}
