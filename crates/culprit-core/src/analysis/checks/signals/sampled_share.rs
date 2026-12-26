//! Register the portable check of statements that were active for much longer than before.

use super::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_checks::sampled_share::SampledShareDiagnosis;

check!(SampledShareCheck: culprit_checks::sampled_share::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&SampledShareDiagnosis)
}
