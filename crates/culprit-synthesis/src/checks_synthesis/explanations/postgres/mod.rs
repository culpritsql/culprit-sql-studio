use super::*;
use culprit_core::evidence::NativeProjection;
use culprit_model::locate_error;
pub(super) mod timescale;

pub(super) fn failure_context(
    fact: &culprit_core::facts::PostgresFact,
) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)> {
    Some(match fact {
        culprit_core::facts::PostgresFact::PostgresLog(row) => (row.position, row.statement.clone(), None),
        _ => return None,
    })
}

pub(super) fn focused_report(
    _fact: &culprit_core::facts::PostgresFact,
    _report: &DiagnosticReport,
    _original: &dyn OriginalProjection<NativeProjection>,
    _position: usize,
) -> Result<Explanation> {
    Err(locate_error!(invalid()))
}
