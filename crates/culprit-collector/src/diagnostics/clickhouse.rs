use super::*;
use culprit_core::facts::ClickhouseFact;

pub(super) async fn follow_up(_fact: &ClickhouseFact, _context: FollowUpContext<'_>) -> Result<FollowUp> {
    Ok(FollowUp::Standard)
}

pub(super) fn qualify(
    _fact: &ClickhouseFact,
    _input: &DiagnosticInput,
    _assignment: &DiagnosticAssignment,
    _update: &mut DiagnosticUpdate,
) -> Option<Result<()>> {
    None
}
