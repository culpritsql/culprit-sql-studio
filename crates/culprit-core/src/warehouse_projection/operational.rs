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
    let capture = WindowCapture { capture, native_clock };
    match read {
        OperationalWindowRead::RequestGrants => capture.append_request_grants(roster, telemetry),
        OperationalWindowRead::CompletedSpills => capture.append_completed_spills(captures, projection, telemetry),
        OperationalWindowRead::SessionMemory => capture.append_session_memory(telemetry),
    }
}
