//! Synthesis durable state, automatic synthesis scheduling and derived output commits.
pub(crate) mod automatic;
pub(crate) mod capture;
pub(crate) mod output;

use crate::collector::outbox::repository::CaptureTx;
use crate::collector::outbox::{artifacts::ValidatedCapture, records::outputs, repository::Capture};
use culprit_core::telemetry::{counter_history_barrier, diagnostic_custody::eligible_manifest};
use culprit_model::error_detail::OutboxProblem;
use culprit_model::{Result, locate_error};
use culprit_protocol::DiagnosticCaptureRef;

pub(crate) fn pin_diagnostic_history_for_commit(
    tx: &CaptureTx<'_>,
    capture: &Capture,
    validated: &ValidatedCapture,
) -> Result<()> {
    let source =
        validated.manifest.description.as_ref().ok_or_else(|| locate_error!(OutboxProblem::Integrity.error()))?;
    let parent = DiagnosticCaptureRef {
        capture: capture.identity.clone(),
        manifest_sha256: validated.manifest_sha.clone().into(),
        source_scope_id: source.captured_range()?.scope_id,
    };
    let finished_at =
        validated.manifest.finished_at.as_deref().ok_or_else(|| locate_error!(OutboxProblem::Integrity.error()))?;
    if counter_history_barrier(source)
        || eligible_manifest(source, validated.manifest.investigation.as_ref(), &validated.manifest.references)?
    {
        automatic::pin_diagnostic_history(tx, &parent, source, &validated.manifest.started_at, finished_at)?;
    }
    Ok(())
}

pub(crate) fn before_remove(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    automatic::before_remove(tx, id)?;
    outputs::retire_primary(tx, id)
}

pub(crate) fn archived(tx: &CaptureTx<'_>, id: &str) -> Result<()> {
    if let Some(primary) = outputs::primary_for_output(tx, id)?
        && !crate::collector::outbox::repository::selection::contains(tx, &primary)?
        && !automatic::pending(tx, &primary)?
    {
        outputs::retire_output(tx, id)?;
    }
    Ok(())
}
