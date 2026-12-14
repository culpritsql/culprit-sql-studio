//! Register the owner's actual-plan configuration diagnosis in the saved-report pipeline.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_mssql::last_actual_plans::LastActualPlans;

pub(crate) const CHECKS: &[crate::analysis::checks::BuiltinCheck] = &[&LastActualPlansCheck];

check!(LastActualPlansCheck: culprit_mssql::last_actual_plans::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&LastActualPlans)
}
