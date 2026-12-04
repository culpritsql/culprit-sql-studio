use super::*;
use crate::{
    WindowMemoryGrantKind, WindowMemoryGrantPoint, WindowSpillPoint, WindowTelemetry,
    warehouse_projection::BuiltinWarehouseProjection,
};
use culprit_protocol::OperationalWindowRead;

pub(super) fn append(
    read: OperationalWindowRead,
    capture: &EvidenceCapture,
    captures: &[&EvidenceCapture],
    native_clock: &WindowNativeClock,
    roster: &culprit_model::Roster,
    projection: &BuiltinWarehouseProjection,
    telemetry: &mut WindowTelemetry,
) -> Result<()> {
    match read {
        OperationalWindowRead::RequestGrants => {
            if let Ok(analysis) = crate::retained_synthesis::collected_resources::request_memory_in(capture, roster) {
                telemetry.memory_grants.push(WindowMemoryGrantPoint {
                    original: super::reference(capture)?,
                    native_clock: native_clock.clone(),
                    read_complete: capture.is_read_complete(),
                    kind: WindowMemoryGrantKind::RequestGrants,
                    report: analysis.report,
                });
            }
        }
        OperationalWindowRead::CompletedSpills => {
            let def_capture = captures.iter().copied().find(|candidate| {
                candidate.range_id() != capture.range_id()
                    && candidate.families().contains(&EvidenceFamily::ObjectDefinitions)
                    && candidate
                        .source()
                        .observation
                        .snapshot()
                        .is_some_and(|s| projection.spill_definitions(s.dataset))
            });
            let spill_analysis = def_capture
                .and_then(|defs| {
                    crate::retained_synthesis::collected_resources::completed_spills(capture, Some(defs)).ok()
                })
                .or_else(|| crate::retained_synthesis::collected_resources::completed_spills(capture, None).ok());
            if let Some(analysis) = spill_analysis {
                telemetry.spills.push(WindowSpillPoint {
                    original: super::reference(capture)?,
                    native_clock: native_clock.clone(),
                    read_complete: capture.is_read_complete(),
                    report: analysis.report,
                });
            }
        }
        OperationalWindowRead::SessionMemory => {
            if let Ok(analysis) = crate::retained_synthesis::collected_resources::session_memory(capture) {
                telemetry.memory_grants.push(WindowMemoryGrantPoint {
                    original: super::reference(capture)?,
                    native_clock: native_clock.clone(),
                    read_complete: capture.is_read_complete(),
                    kind: WindowMemoryGrantKind::SessionMemory,
                    report: analysis.report,
                });
            }
        }
    }
    Ok(())
}
