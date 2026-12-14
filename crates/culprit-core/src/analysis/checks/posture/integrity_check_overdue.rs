//! Register the portable posture rule in the prepared report pipeline.

use crate::Finding;
use crate::analysis::checks::context::CheckContext;

use culprit_checks::posture::integrity_check_overdue as portable;

check!(IntegrityCheckOverdueCheck: portable::DECLARATION, kit = run);

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&portable::bind(context.posture()))
}
