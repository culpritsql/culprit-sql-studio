use super::*;
use culprit_core::evidence::NativeProjection;
use culprit_model::locate_error;

pub(super) fn failure_context(
    fact: &culprit_core::facts::MysqlFact,
) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)> {
    Some(match fact {
        culprit_core::facts::MysqlFact::MysqlErrorLog(row) => {
            (row.position, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }, None)
        }
        _ => return None,
    })
}

pub(super) fn focused_report(
    _fact: &culprit_core::facts::MysqlFact,
    _report: &DiagnosticReport,
    _original: &dyn OriginalProjection<NativeProjection>,
    _position: usize,
) -> Result<Explanation> {
    Err(locate_error!(invalid()))
}
