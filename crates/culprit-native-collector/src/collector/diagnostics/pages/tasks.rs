//! Paired populations name their exact original frame in the authenticated source manifest before acquisition.

use super::*;
use culprit_model::error_detail::{DeliveryProblem, OutboxProblem};
use culprit_model::locate_error;
use culprit_protocol::DiagnosticCaptureRef;
use tokio_util::sync::CancellationToken;

pub(crate) async fn resolve_original_activity(
    outbox: &mut Outbox,
    connection: &str,
    reference: &DiagnosticCaptureRef,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    cancellation: &CancellationToken,
) -> Result<Option<Box<DiagnosticInput>>> {
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let mut held = outbox.hold_diagnostic_input(reference, DIAGNOSTIC_CONTROLLER_VERSION).await?;
    if held.is_none() {
        let Some(recovery) = recovery else {
            return Err(locate_error!(Error::new(
                culprit_model::ErrorCode::NotFound,
                culprit_model::message!("collection.invalid_source")
            ))
            .with_detail(ErrorDetail::Outbox(OutboxProblem::MissingCapture)));
        };
        if outbox.recovery_store_id() != Some(recovery.id()) {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        check_archive_answers(recovery)?;
        let read = async {
            let advertised = recovery.capture_manifest(&reference.capture).await?;
            if culprit_evidence::delivery::heads::capture_reference(&advertised)? != *reference {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
            let recovered = diagnostic_recovery::load_diagnostic_input(recovery, &advertised.range_id).await?;
            if recovered.range().manifest_digest() != advertised.digest()?
                || culprit_evidence::delivery::heads::capture_reference(recovered.range().manifest())? != *reference
            {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
            Ok(recovered)
        };
        let Some(recovered) = read_recovery(read, cancellation).await? else { return Ok(None) };
        outbox.cache_diagnostic_evidence(connection, recovered).await?;
        held = outbox.hold_diagnostic_input(reference, DIAGNOSTIC_CONTROLLER_VERSION).await?;
    }
    let original = held.ok_or_else(|| locate_error!(OutboxProblem::MissingCapture.error()))?;
    if original.parent != *reference
        || !matches!(original.source.observation, SourceObservation::Activity { header: None, scope: None, .. })
    {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    Ok(Some(original))
}
