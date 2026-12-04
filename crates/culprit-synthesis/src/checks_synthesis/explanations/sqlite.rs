use super::*;
use culprit_core::evidence::NativeProjection;
use culprit_model::locate_error;

pub(super) fn focused_report(
    _fact: &culprit_core::facts::SqliteFact,
    _report: &DiagnosticReport,
    _original: &dyn OriginalProjection<NativeProjection>,
    _position: usize,
) -> Result<Explanation> {
    Err(locate_error!(invalid()))
}

pub(super) fn failure_context(
    _fact: &culprit_core::facts::SqliteFact,
) -> Option<(u32, DefinitionPayload, Option<ActivityClient>)> {
    None
}
