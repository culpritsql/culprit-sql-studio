//! Paired populations name their exact original frame in the authenticated source manifest before acquisition.

use super::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::DiagnosticCaptureRef;
use tokio_util::sync::CancellationToken;

pub(crate) async fn resolve_original_activity(
    outbox: &mut Outbox,
    connection: &str,
    reference: &DiagnosticCaptureRef,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    cancellation: &CancellationToken,
) -> Judged<Option<Box<DiagnosticInput>>> {
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let read = EvidenceRead { operation: "read-activity", connection, capture: &reference.capture, row: None };
    let Some(original) = whole_input(outbox, read, reference, recovery, cancellation).await? else { return Ok(None) };
    if original.parent != *reference
        || !matches!(original.source.observation, SourceObservation::Activity { header: None, scope: None, .. })
    {
        return Err(rule_broken!(DeliveryProblem::Integrity.error()));
    }
    Ok(Some(original))
}
