use super::*;
use culprit_core::facts::PostgresFact;

pub(super) async fn follow_up(_fact: &PostgresFact, _context: FollowUpContext<'_>) -> Result<FollowUp> {
    Ok(FollowUp::Standard)
}

pub(super) fn qualify(
    _fact: &PostgresFact,
    _input: &DiagnosticInput,
    _assignment: &DiagnosticAssignment,
    _update: &mut DiagnosticUpdate,
) -> Option<Result<()>> {
    None
}
