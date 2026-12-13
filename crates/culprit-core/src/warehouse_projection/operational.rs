use crate::{
    Result, WindowNativeClock, WindowTelemetry, evidence::EvidenceCapture, telemetry::DiagnosticCaptureRef,
    warehouse_projection::BuiltinWarehouseProjection,
};
use culprit_protocol::OperationalWindowRead;

pub(super) struct WindowCapture<'a> {
    pub capture: &'a EvidenceCapture,
    pub native_clock: &'a WindowNativeClock,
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
    use crate::{WindowMemoryGrantKind, WindowMemoryGrantPoint, retained_synthesis::collected_resources};
    let original = WindowCapture { capture, native_clock };
    let (kind, analysis) = match read {
        OperationalWindowRead::RequestGrants => {
            (WindowMemoryGrantKind::RequestGrants, collected_resources::request_memory_in(capture, roster))
        }
        OperationalWindowRead::SessionMemory => {
            (WindowMemoryGrantKind::SessionMemory, collected_resources::session_memory_in(capture, roster))
        }
        OperationalWindowRead::CompletedSpills => {
            return original.append_completed_spills(captures, projection, telemetry);
        }
    };
    if let Ok(analysis) = analysis {
        telemetry.memory_grants.push(WindowMemoryGrantPoint {
            original: original.reference()?,
            native_clock: native_clock.clone(),
            read_complete: capture.is_read_complete(),
            kind,
            report: analysis.report,
        });
    }
    Ok(())
}
