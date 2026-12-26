//! Register the portable check of who did most of one kind of recorded work.

use super::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_checks::work_share::WorkShareDiagnosis;

check!(WorkShareCheck: culprit_checks::work_share::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&WorkShareDiagnosis)
}
