use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::{WindowTelemetry, evidence::EvidenceCapture, warehouse_projection::BuiltinWarehouseProjection};
use culprit_model::error::Result;
use culprit_model::reports::memory_participants::MemoryParticipantsReport;
use culprit_protocol::{
    DiagnosticCaptureRef, OperationalWindowRead, WindowMemoryGrantKind, WindowMemoryGrantPoint, WindowNativeClock,
};

/// A warehouse row and its interpretation are registered together by the native owner.
pub(super) struct MemoryProjection {
    pub kind: WindowMemoryGrantKind,
    pub analyze:
        fn(&EvidenceCapture, &culprit_model::Roster) -> Result<CollectedResourceAnalysis<MemoryParticipantsReport>>,
}

pub(super) struct WindowCapture<'a> {
    pub capture: &'a EvidenceCapture,
    pub native_clock: &'a WindowNativeClock,
    pub roster: &'a culprit_model::Roster,
}

impl WindowCapture<'_> {
    pub(super) fn reference(&self) -> Result<DiagnosticCaptureRef> {
        culprit_evidence::original_projection::references::from_capture(self.capture)
    }
}

pub(super) fn append(
    read: OperationalWindowRead,
    capture: &EvidenceCapture,
    captures: &[&EvidenceCapture],
    native_clock: &WindowNativeClock,
    roster: &culprit_model::Roster,
    projection: &BuiltinWarehouseProjection,
    telemetry: &mut WindowTelemetry,
) -> Result<()> {
    let original = WindowCapture { capture, native_clock, roster };
    let memory = match read {
        OperationalWindowRead::RequestGrants => super::mssql::MEMORY,
        OperationalWindowRead::SessionMemory => super::mysql::MEMORY,
        OperationalWindowRead::CompletedSpills => {
            return original.append_completed_spills(captures, projection, telemetry);
        }
    };
    if let Ok(analysis) = (memory.analyze)(capture, roster) {
        telemetry.memory_grants.push(WindowMemoryGrantPoint {
            original: original.reference()?,
            native_clock: native_clock.clone(),
            read_complete: capture.is_read_complete(),
            kind: memory.kind,
            report: analysis.report,
        });
    }
    Ok(())
}
