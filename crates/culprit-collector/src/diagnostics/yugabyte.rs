use super::*;
use culprit_core::facts::YugabyteFact;

pub(super) async fn follow_up(_fact: &YugabyteFact, _context: FollowUpContext<'_>) -> Result<FollowUp> {
    Ok(FollowUp::Standard)
}

pub(super) fn qualify(
    _fact: &YugabyteFact,
    _input: &DiagnosticInput,
    _assignment: &DiagnosticAssignment,
    _update: &mut DiagnosticUpdate,
) -> Option<Result<()>> {
    None
}
