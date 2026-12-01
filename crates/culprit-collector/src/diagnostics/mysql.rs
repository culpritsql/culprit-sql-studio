use super::*;
use culprit_core::facts::MysqlFact;

pub(super) async fn follow_up(_fact: &MysqlFact, _context: FollowUpContext<'_>) -> Result<FollowUp> {
    Ok(FollowUp::Standard)
}

pub(super) fn qualify(
    _fact: &MysqlFact,
    _input: &DiagnosticInput,
    _assignment: &DiagnosticAssignment,
    _update: &mut DiagnosticUpdate,
) -> Option<Result<()>> {
    None
}
