//! One bounded collector observation per real baseline attempt; no driver, retry loop or native availability claim.

use super::repository::{CaptureTx, Journal, JournalRead};
use super::*;
use culprit_collector_host::outbox::records::connection_control as record;
use culprit_model::locate_error;
use culprit_model::{
    CaptureIdentity,
    error_detail::{DeliveryProblem, OutboxProblem},
    identity::ConfiguredConnectionIdentity,
    time::canonical_time,
};
use culprit_protocol::connection_control::{
    CollectorCaptureOutcome, CollectorConnectionObservation, CollectorConnectionOriginalEvidence,
    MAX_CONNECTION_CONTROL_BYTES,
};
use culprit_protocol::{OutboxCaptureState, OutboxLimits, SourceWorkState, collector_fleet::DiagnosticAttemptReceipt};
use serde::{Deserialize, Serialize};

mod evidence;
pub(super) use evidence::Original;
mod writer;
pub(super) use writer::complete_output;
#[cfg(test)]
mod tests;

const REQUEST_BYTES: usize = 4096;
const METADATA_BYTES: usize = MAX_CONNECTION_CONTROL_BYTES + REQUEST_BYTES;
const OUTPUT_ALLOWANCE: u64 = MAX_CONNECTION_CONTROL_BYTES as u64 + CAPTURE_ALLOWANCE + REQUEST_BYTES as u64;
const PENDING_ALLOWANCE: u64 = OUTPUT_ALLOWANCE + METADATA_BYTES as u64;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registration {
    target: ConfiguredConnectionIdentity,
    started_at: String,
    purpose: AttemptPurpose,
}

/// A failed read always leaves a record, because the record frees its slot. This decides what else is recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttemptPurpose {
    /// A scheduled read of a connection also records its success.
    Baseline,
    /// A failed capture stays until the investigation that asked for it has written down the result.
    Investigation,
    FileFeed,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Completion {
    outcome: CollectorCaptureOutcome,
    elapsed_ms: f64,
}
impl Completion {
    pub(super) fn new(outcome: CollectorCaptureOutcome, elapsed_ms: f64) -> Result<Self> {
        if outcome == CollectorCaptureOutcome::Unknown || !elapsed_ms.is_finite() || elapsed_ms < 0.0 {
            return Err(locate_error!(integrity()));
        }
        Ok(Self { outcome, elapsed_ms })
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    registration: Registration,
    completion: Option<Completion>,
    snapshot: Option<CollectorConnectionObservation>,
    output: Option<CaptureIdentity>,
}

pub(super) fn registration(
    namespace: &str,
    revision: &str,
    name: &str,
    engine: culprit_model::EngineId,
    purpose: AttemptPurpose,
) -> Result<Registration> {
    Ok(Registration {
        target: ConfiguredConnectionIdentity::new(namespace, revision, name, engine)?,
        started_at: chrono::Utc::now().to_rfc3339(),
        purpose,
    })
}
pub(super) fn enroll(tx: &CaptureTx<'_>, id: &str, registration: &Registration) -> Result<()> {
    if registration.purpose == AttemptPurpose::Investigation {
        record::hold_result(tx, id)?;
    }
    let pending = Pending { registration: registration.clone(), completion: None, snapshot: None, output: None };
    record::enroll(tx, id, &encode(&pending)?)
}
fn encode(value: &impl Serialize) -> Result<String> {
    let mut buffer = durable_fs::LimitedBuffer::new(METADATA_BYTES);
    serde_json::to_writer(&mut buffer, value)
        .map_err(|_| locate_error!(if buffer.exceeded() { problem(OutboxProblem::Capacity) } else { integrity() }))?;
    String::from_utf8(buffer.into_bytes()).map_err(|_| locate_error!(integrity()))
}
fn decode_pending(id: &str, encoded: Option<String>) -> Result<Option<Pending>> {
    encoded
        .map(|value| {
            if value.len() > METADATA_BYTES {
                return Err(locate_error!(integrity()));
            }
            let pending: Pending = repository::decode(&value)?;
            if !pending.registration.target.is_valid()
                || canonical_time(&pending.registration.started_at).is_err()
                || pending.completion.as_ref().is_some_and(|completion| {
                    !completion.elapsed_ms.is_finite()
                        || completion.elapsed_ms < 0.0
                        || completion.outcome == CollectorCaptureOutcome::Unknown
                })
                || pending
                    .snapshot
                    .as_ref()
                    .is_some_and(|snapshot| !snapshot.is_valid() || snapshot.original.capture.observation_id != id)
                || pending.output.as_ref().is_some_and(|output| !output.is_valid() || pending.snapshot.is_none())
            {
                return Err(locate_error!(integrity()));
            }
            Ok(pending)
        })
        .transpose()
}
fn read_pending(conn: &JournalRead<'_>, id: &str) -> Result<Option<Pending>> {
    decode_pending(id, record::pending(conn, id)?)
}
fn save_pending(tx: &CaptureTx<'_>, id: &str, pending: &Pending) -> Result<()> {
    record::save_pending(tx, id, &encode(pending)?)
}
pub(super) fn complete_attempt(
    journal: &mut Journal,
    capture: &repository::Capture,
    completion: &Completion,
) -> Result<()> {
    let id = &capture.identity.observation_id;
    let Some(mut pending) = journal.with_conn(|conn| read_pending(conn, id))? else { return Ok(()) };
    if capture.state != OutboxCaptureState::Capturing || pending.snapshot.is_some() || pending.completion.is_some() {
        return Err(locate_error!(DeliveryProblem::Conflict.error()));
    }
    pending.completion = Some(completion.clone());
    journal.with_tx(|tx| save_pending(tx, id, &pending))
}
/// Called by the SAME terminal transaction. Subsequent retries cannot regenerate its body or clocks.
pub(super) fn seal(
    tx: &CaptureTx<'_>,
    capture: &repository::Capture,
    state: OutboxCaptureState,
    original: Option<Original<'_>>,
) -> Result<()> {
    let Some(mut pending) = read_pending(tx, &capture.identity.observation_id)? else { return Ok(()) };
    if let Some(snapshot) = &pending.snapshot {
        return if snapshot.original.capture == capture.identity { Ok(()) } else { Err(locate_error!(integrity())) };
    }
    if state == OutboxCaptureState::Ready && pending.registration.purpose != AttemptPurpose::Baseline {
        return record::withdraw(tx, &capture.identity.observation_id);
    }
    let original = original.filter(|attempt| attempt.manifest.finished_at.is_some());
    let (outcome, elapsed) = pending
        .completion
        .as_ref()
        .map(|completion| (completion.outcome, Some(completion.elapsed_ms)))
        .unwrap_or((CollectorCaptureOutcome::Unknown, None));
    let native = if state == OutboxCaptureState::Ready {
        original
            .and_then(|attempt| attempt.manifest.description.as_ref())
            .map(CollectionDescription::native_connection_link)
            .transpose()?
            .flatten()
    } else {
        None
    };
    let snapshot = CollectorConnectionObservation {
        original: DiagnosticAttemptReceipt {
            capture: capture.identity.clone(),
            manifest_sha256: original.map(|attempt| attempt.sha256.into()),
        },
        original_state: state,
        original_status: original.map(|attempt| attempt.manifest.status.clone()),
        original_evidence: match original {
            None => CollectorConnectionOriginalEvidence::ManifestUnavailable,
            Some(attempt) => attempt.evidence(&pending.registration.target.engine, outcome),
        },
        source_work: capture.source_work,
        collector_outcome: outcome,
        collector_started_at: pending.registration.started_at.clone(),
        collector_finished_at: chrono::Utc::now().to_rfc3339(),
        collector_elapsed_ms: elapsed,
        connections: original
            .and_then(|attempt| attempt.manifest.read_metrics.as_ref())
            .and_then(|metrics| metrics.connection_work.as_deref())
            .cloned(),
        original_source_queries: original.map(|attempt| attempt.manifest.source_queries),
        native,
    };
    if !snapshot.is_valid() {
        return Err(locate_error!(integrity()));
    }
    pending.snapshot = Some(snapshot);
    save_pending(tx, &capture.identity.observation_id, &pending)
}

pub(super) fn reserve_allowance(
    tx: &JournalRead<'_>,
    request: &CollectionRequest,
    registration: Option<&Registration>,
    count: u32,
    used: u64,
    charge: u64,
    limits: &OutboxLimits,
) -> Result<()> {
    let mut pending = record::pending_count(tx)?;
    if let CollectionSelection::CollectorConnection { attempt } = &request.selection {
        let control = read_pending(tx, &attempt.observation_id)?.ok_or_else(|| locate_error!(integrity()))?;
        if control.snapshot.as_ref().is_none_or(|snapshot| snapshot.original.capture != *attempt)
            || *request != writer::request(&control)?
            || registration.is_some()
            || repository::encode(request)?.len() > REQUEST_BYTES
        {
            return Err(locate_error!(integrity()));
        }
        pending = pending.checked_sub(1).ok_or_else(|| locate_error!(integrity()))?;
    }
    if registration.is_some() {
        pending = pending.checked_add(1).ok_or_else(|| locate_error!(integrity()))?;
    }
    let headroom = u64::from(pending).checked_mul(PENDING_ALLOWANCE).ok_or_else(|| locate_error!(integrity()))?;
    let captures = count.checked_add(1).and_then(|value| value.checked_add(pending));
    let bytes = used.checked_add(charge).and_then(|bytes| bytes.checked_add(headroom));
    repository::require_room(limits, captures, bytes)
}
fn integrity() -> culprit_model::Error {
    problem(OutboxProblem::Integrity)
}

pub(super) fn allocated_output(
    tx: &CaptureTx<'_>,
    request: &CollectionRequest,
    output: &CaptureIdentity,
) -> Result<()> {
    let CollectionSelection::CollectorConnection { attempt } = &request.selection else { return Ok(()) };
    let mut pending = read_pending(tx, &attempt.observation_id)?.ok_or_else(|| locate_error!(integrity()))?;
    if pending.output.is_some()
        || pending.snapshot.as_ref().is_none_or(|snapshot| snapshot.original.capture != *attempt)
    {
        return Err(locate_error!(integrity()));
    }
    pending.output = Some(output.clone());
    record::allocate(tx, &attempt.observation_id, &output.observation_id, &encode(&pending)?)
}

pub(super) fn is_observed(journal: &Journal, id: &str) -> Result<bool> {
    journal.with_conn(|conn| read_pending(conn, id)).map(|pending| pending.is_some())
}
