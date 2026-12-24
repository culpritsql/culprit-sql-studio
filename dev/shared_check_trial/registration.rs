//! Register the trial's shared rule against the admitted scan.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;
use culprit_checks::trial_often_run::TrialOftenRunDiagnosis;

check!(TrialOftenRunCheck: culprit_checks::trial_often_run::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&TrialOftenRunDiagnosis)
}
