//! Source-free revision intake. Authentication belongs to the original archive/Outbox reader; JSONL is unverified.

use culprit_core::analysis::incident_history::{HistoryRevision, explain};
use culprit_core::telemetry::*;
use culprit_model::{error::Result, limits::OperationHandle};
use culprit_model::{
    error_detail::{CollectionStop, DeliveryProblem},
    valid_digest,
};
use culprit_protocol::reports::incident_history_report::{IncidentHistoryProvenance, IncidentHistoryReport};
use culprit_protocol::{TelemetryStream, batch_id};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

/// Local artifact limits are independent of native collection, delivery and archive-read budgets.
pub const MAX_HISTORY_FILE_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_HISTORY_LINE_BYTES: usize = 256 * 1024;
pub const MAX_HISTORY_FILE_RECORDS: usize = 4_096;
pub const HISTORY_IMPORT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The existing blocking-work pool retains the file and its permit after caller cancellation. No native owner exists.
pub async fn open_selected_file(
    blocking: &crate::BlockingPool,
    path: std::path::PathBuf,
) -> Result<IncidentHistoryReport> {
    let guard = culprit_model::limits::OperationGuard::new(HISTORY_IMPORT_TIMEOUT)?;
    let operation = guard.handle();
    let remaining = operation.remaining();
    let language = culprit_model::i18n::current();
    tokio::time::timeout(
        remaining,
        blocking.run(move || culprit_model::i18n::scope(&language.code, || import_file(&path, &operation))),
    )
    .await
    .map_err(|_| CollectionStop::TimedOut.error())?
}

/// Only the person's chosen regular file is opened. No source/credential/destination discovery occurs.
/// Use the existing bounded blocking-work owner; this handle is checked before every read and after interpretation.
pub fn import_file(path: &Path, operation: &OperationHandle) -> Result<IncidentHistoryReport> {
    check(operation)?;
    let metadata = std::fs::metadata(path).map_err(|_| unreadable())?;
    if !metadata.is_file() || metadata.len() > MAX_HISTORY_FILE_BYTES {
        return Err(DeliveryProblem::Capacity.error());
    }
    check(operation)?;
    let file = crate::private_fs::open_regular(path).map_err(|_| unreadable())?;
    let metadata = file.metadata().map_err(|_| unreadable())?;
    if !metadata.is_file() || metadata.len() > MAX_HISTORY_FILE_BYTES {
        return Err(DeliveryProblem::Capacity.error());
    }
    import_reader(file, operation)
}

/// Existing OperationalSamples ExportedRecord JSONL, not a new incident file format or source attestation.
pub fn import_reader(reader: impl Read, operation: &OperationHandle) -> Result<IncidentHistoryReport> {
    check(operation)?;
    // A bounded read includes one byte of lookahead so a growing/oversized file cannot become a complete prefix.
    let mut reader = BufReader::new(reader.take(MAX_HISTORY_FILE_BYTES + 1));
    let mut bytes = 0u64;
    let mut records = Vec::new();
    loop {
        check(operation)?;
        let mut line = Vec::new();
        let used = reader
            .by_ref()
            .take((MAX_HISTORY_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut line)
            .map_err(|_| unreadable())?;
        if used == 0 {
            break;
        }
        check(operation)?;
        bytes = bytes.checked_add(used as u64).ok_or_else(capacity)?;
        if bytes > MAX_HISTORY_FILE_BYTES
            || line.len() > MAX_HISTORY_LINE_BYTES
            || records.len() >= MAX_HISTORY_FILE_RECORDS
        {
            return Err(capacity());
        }
        // No serde or I/O error includes a private line, path, raw value or credential in the public error.
        let row = ExportedRecord::decode_current(&line).map_err(|_| invalid())?;
        validate_imported(&row)?;
        records.push(row);
    }
    if records.is_empty() {
        return Err(invalid());
    }
    let selected = records
        .iter()
        .map(|row| Ok(HistoryRevision { revision: revision(row)?, original: None }))
        .collect::<Result<Vec<_>>>()?;
    let report = explain(&selected, IncidentHistoryProvenance::ImportedArtifact, true)?;
    check(operation)?;
    Ok(report)
}

fn validate_imported(row: &ExportedRecord) -> Result<()> {
    if !row.capture.is_valid()
        || row.batch_id != batch_id(&row.capture.observation_id, TelemetryStream::OperationalSamples)?
        || !row.record_id.as_deref().is_some_and(valid_digest)
        || !row.record.is_valid()
    {
        return Err(invalid());
    }
    revision(row)?;
    Ok(())
}

fn revision(row: &ExportedRecord) -> Result<&DiagnosticRevision> {
    let TelemetryRecord::Operational(observation) = &row.record else { return Err(invalid()) };
    let culprit_core::ObservationBody::DiagnosticRevision(revision) = &observation.body else { return Err(invalid()) };
    if observation.source != DIAGNOSTICS_SOURCE || observation.key != revision.id || !revision.is_valid() {
        return Err(invalid());
    }
    Ok(revision)
}

/// This checks canonical source/row binding; the caller must already own authenticated original bytes.
#[cfg(feature = "collector")]
pub(crate) use culprit_core::retained_synthesis::incident_history::from_original;
fn check(operation: &OperationHandle) -> Result<()> {
    if operation.is_cancelled() {
        return Err(CollectionStop::Cancelled.error());
    }
    if operation.remaining().is_zero() {
        return Err(CollectionStop::TimedOut.error());
    }
    Ok(())
}
fn unreadable() -> culprit_model::error::Error {
    culprit_model::error::Error::invalid(culprit_model::t!("view.incident_history.import.unreadable"))
}
fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}
fn capacity() -> culprit_model::error::Error {
    DeliveryProblem::Capacity.error()
}

#[cfg(test)]
mod tests;
