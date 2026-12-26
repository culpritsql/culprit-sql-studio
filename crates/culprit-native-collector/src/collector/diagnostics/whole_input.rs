//! A sample with all its rows and with the incidents of its database, from here or from the archive.

use super::*;
use culprit_evidence::delivery::heads::capture_reference;
use culprit_protocol::DiagnosticCaptureRef;

/// It stays here until the caller's step is over, see `Outbox::finish_step`. None if the caller waits no longer.
pub(super) async fn whole_input(
    outbox: &mut Outbox,
    whole: EvidenceRead<'_>,
    reference: &DiagnosticCaptureRef,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    wait: &dyn ArchiveWait,
) -> Result<Option<Box<DiagnosticInput>>> {
    let held = outbox.hold_diagnostic_input(reference, DIAGNOSTIC_CONTROLLER_VERSION).await?;
    if held.is_some() {
        return Ok(held);
    }
    let missing = || {
        locate_error!(Error::new(
            culprit_model::ErrorCode::NotFound,
            culprit_model::message!("collection.invalid_source")
        ))
        .with_detail(ErrorDetail::Outbox(OutboxProblem::MissingCapture))
    };
    let Some(recovery) = recovery else { return Err(missing()) };
    if outbox.recovery_store_id() != Some(recovery.id()) {
        return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
    }
    outbox.known_unusable(whole)?;
    check_archive_answers(recovery)?;
    let read = async {
        let advertised = recovery.capture_manifest(&reference.capture).await?;
        if capture_reference(&advertised)? != *reference {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let recovered = diagnostic_recovery::load_diagnostic_input(recovery, &advertised.range_id).await?;
        let range = recovered.range();
        if range.manifest_digest() != advertised.digest()? || capture_reference(range.manifest())? != *reference {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        Ok(recovered)
    };
    let recovered = read_recovery(read, wait).await.inspect_err(|error| outbox.unusable(whole, error))?;
    let Some(recovered) = recovered else { return Ok(None) };
    let cached = outbox.cache_diagnostic_evidence(whole.connection, recovered).await;
    cached.inspect_err(|error| outbox.unusable(whole, error))?;
    let held = outbox.hold_diagnostic_input(reference, DIAGNOSTIC_CONTROLLER_VERSION).await?;
    held.ok_or_else(|| locate_error!(OutboxProblem::MissingCapture.error())).map(Some)
}
