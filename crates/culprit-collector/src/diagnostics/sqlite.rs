use super::*;
use culprit_core::facts::SqliteFact;

pub(super) async fn follow_up(_fact: &SqliteFact, _context: FollowUpContext<'_>) -> Result<FollowUp> {
    Ok(FollowUp::Standard)
}

pub(super) fn qualify(
    _fact: &SqliteFact,
    _input: &DiagnosticInput,
    _assignment: &DiagnosticAssignment,
    _update: &mut DiagnosticUpdate,
) -> Option<Result<()>> {
    None
}
