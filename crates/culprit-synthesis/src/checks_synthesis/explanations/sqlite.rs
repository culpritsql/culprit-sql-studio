use super::*;

pub(super) fn focused_report(
    _fact: &culprit_core::facts::SqliteFact,
    _report: &DiagnosticReport,
    _original: &dyn OriginalProjection,
    _position: usize,
) -> Result<Explanation> {
    Err(invalid())
}

pub(super) fn failure_context(
    _fact: &culprit_core::facts::SqliteFact,
) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)> {
    None
}
