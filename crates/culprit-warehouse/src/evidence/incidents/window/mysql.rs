use super::*;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::{WindowMemoryGrantKind, WindowMemoryGrantPoint, WindowTelemetry, telemetry::MysqlDataset};
pub(super) fn append_operational(
    dataset: MysqlDataset,
    capture: &EvidenceCapture,
    native_clock: &WindowNativeClock,
    telemetry: &mut WindowTelemetry,
) -> Result<()> {
    if dataset == MysqlDataset::SessionMemory
        && let Ok(analysis) = culprit_synthesis::collected_resources::session_memory(capture)
    {
        telemetry.memory_grants.push(WindowMemoryGrantPoint {
            original: super::reference(capture)?,
            native_clock: native_clock.clone(),
            read_complete: capture.is_read_complete(),
            kind: WindowMemoryGrantKind::SessionMemory,
            report: analysis.report,
        });
    }
    Ok(())
}

pub(super) fn project_schema(
    _catalog: &mut culprit_core::WindowSchemaCatalog,
    _dataset: culprit_core::telemetry::SnapshotDataset,
    _fact: &culprit_core::facts::MysqlFact,
) {
}
