//! Register the portable check of what many sessions wait for again and again.

use super::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_checks::repeated_wait::RepeatedWaitDiagnosis;

check!(RepeatedWaitCheck: culprit_checks::repeated_wait::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&RepeatedWaitDiagnosis)
}
