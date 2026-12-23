//! Only the native composition selects catalog and point context for the queue.

use super::*;
pub(super) use crate::collector::outbox::records::queue::{
    backfill, backlog, complete, enforce_metadata_bound, failed, install, next, registration, store_plan,
};
pub(crate) use crate::collector::outbox::records::queue::{before_remove, pending, reserve_allowance};
use crate::collector::outbox::records::queue::{eligible, enroll};
use crate::collector::outbox::repository::CaptureTx;
use culprit_model::locate_error;
use culprit_protocol::DiagnosticCaptureRef;
pub(crate) fn committed(
    tx: &CaptureTx<'_>,
    capture: &capture_journal::Capture,
    validated: &crate::collector::outbox::artifacts::ValidatedCapture,
) -> Result<()> {
    let Some(registration) = registration(tx)? else { return Ok(()) };
    if !eligible(capture.request.collection()) {
        return Ok(());
    }
    let source = validated.manifest.description.as_ref().ok_or_else(|| locate_error!(integrity()))?;
    let original = DiagnosticCaptureRef {
        capture: capture.identity.clone(),
        manifest_sha256: validated.manifest_sha.clone(),
        source_scope_id: source.captured_range()?.scope_id,
    };
    enroll(tx, &registration.key()?, &original)?;
    catalog::retain(
        tx,
        &original,
        source,
        &validated.manifest.started_at,
        validated.manifest.finished_at.as_deref().ok_or_else(|| locate_error!(integrity()))?,
    )?;
    points::retain(
        tx,
        &original,
        source,
        &validated.manifest.started_at,
        validated.manifest.finished_at.as_deref().ok_or_else(|| locate_error!(integrity()))?,
    )?;
    enforce_metadata_bound(tx)
}

pub(super) fn retain_verified(tx: &CaptureTx<'_>, capture: &SynthesisCapture) -> Result<()> {
    catalog::retain(tx, capture.original(), capture.source(), capture.collected_from(), capture.collected_until())?;
    points::retain(tx, capture.original(), capture.source(), capture.collected_from(), capture.collected_until())?;
    enforce_metadata_bound(tx)
}
