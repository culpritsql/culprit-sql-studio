//! Synthesis durable state, automatic synthesis scheduling and derived output commits.
pub(crate) mod automatic;
pub(crate) mod capture;
pub(crate) mod output;

use crate::outbox::{artifacts::ValidatedCapture, records::outputs, repository::Capture};
use culprit_core::telemetry::{
    DiagnosticCaptureRef, OutboxProblem, counter_history_barrier, diagnostic_custody::eligible_manifest,
};
use culprit_model::{Result, locate_error};
use rusqlite::{Connection, Transaction};

pub(crate) fn charged_bytes(conn: &Connection) -> Result<u64> {
    outputs::charged_bytes(conn)?
        .checked_add(automatic::charged_bytes(conn)?)
        .ok_or_else(|| locate_error!(OutboxProblem::Capacity.error()))
}

pub(crate) fn pin_diagnostic_history_for_commit(
    tx: &Transaction<'_>,
    capture: &Capture,
    validated: &ValidatedCapture,
) -> Result<()> {
    let source =
        validated.manifest.description.as_ref().ok_or_else(|| locate_error!(OutboxProblem::Integrity.error()))?;
    let parent = DiagnosticCaptureRef {
        capture: capture.identity.clone(),
        manifest_sha256: validated.manifest_sha.clone(),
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

pub(crate) fn before_remove(tx: &Transaction<'_>, id: &str) -> Result<()> {
    automatic::before_remove(tx, id)?;
    outputs::retire_primary(tx, id)
}

pub(crate) fn archived(tx: &Transaction<'_>, id: &str) -> Result<()> {
    if let Some(primary) = outputs::primary_for_output(tx, id)?
        && !crate::outbox::repository::selection::contains(tx, &primary)?
        && !automatic::pending(tx, &primary)?
    {
        outputs::retire_output(tx, id)?;
    }
    Ok(())
}
