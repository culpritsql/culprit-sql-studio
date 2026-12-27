//! Classify history failures while the reader still knows which input it was opening.
use crate::reports::{self, ReportSummary, SnapshotFileHeader, SnapshotHeader};
use culprit_checks::history::trends::Counters;
use culprit_core::SnapshotDraft as Snapshot;
use culprit_model::{Error, ErrorCode, Roster, error::FailureClass};
use std::{io::ErrorKind, path::Path};

pub(in crate::reports) type ReadResult<T> = Result<T, ReadFailure>;

pub(in crate::reports) enum ReadFailure {
    MissingSidecar,
    Incompatible,
    Unreadable,
}

impl ReadFailure {
    /// Saved JSON and filesystem errors carry an I/O class. Owner refusals do not.
    pub(super) fn from_report(error: &Error) -> Self {
        match (error.code, error.diagnostic().and_then(|diagnostic| diagnostic.class)) {
            (_, Some(FailureClass::Io { .. })) => Self::Unreadable,
            (ErrorCode::Unsupported | ErrorCode::InvalidInput, _) => Self::Incompatible,
            _ => Self::Unreadable,
        }
    }

    fn snapshot(error: &Error, bytes: &[u8]) -> Self {
        // Inspect only a failed read's header. Never open the same report twice to classify it.
        let version =
            serde_json::from_slice::<SnapshotFileHeader>(bytes).ok().and_then(|header| match header.snapshot {
                Some(snapshot) => snapshot.and_then(|snapshot| snapshot.format),
                None => header.format,
            });
        if version.is_some_and(|version| version != culprit_core::SNAPSHOT_FORMAT) {
            return Self::Incompatible;
        }
        Self::from_report(error)
    }
}

fn sidecar(path: &Path) -> ReadResult<Vec<u8>> {
    reports::read_file(path).map_err(|error| match error.kind() {
        ErrorKind::NotFound => ReadFailure::MissingSidecar,
        _ => ReadFailure::Unreadable,
    })
}

/// A summary that isn't there, or that another version wrote, points to no report. One that can't be read says nothing
/// about the reports, so it is an error that names the file.
pub(in crate::reports) fn present<T>(path: &Path, read: ReadResult<T>) -> culprit_model::error::Result<Option<T>> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(ReadFailure::MissingSidecar | ReadFailure::Incompatible) => Ok(None),
        Err(ReadFailure::Unreadable) => Err(reports::unreadable_summary(path)),
    }
}

pub(in crate::reports) fn summary(path: &Path) -> ReadResult<ReportSummary> {
    pointer(path).map(|pointer| pointer.summary)
}

pub(in crate::reports) fn pointer(path: &Path) -> ReadResult<reports::StoredSummary> {
    let bytes = sidecar(path)?;
    // Look at the format first, because another version can also lack or rename a field.
    let header: SnapshotHeader = serde_json::from_slice(&bytes).map_err(|_| ReadFailure::Unreadable)?;
    if header.format != Some(culprit_core::SNAPSHOT_FORMAT) {
        return Err(ReadFailure::Incompatible);
    }
    let mut pointer: reports::StoredSummary = serde_json::from_slice(&bytes).map_err(|_| ReadFailure::Unreadable)?;
    let summary = &mut pointer.summary;
    if !reports::valid_report_id(&summary.id) {
        return Err(ReadFailure::Unreadable);
    }
    summary.render_messages();
    Ok(pointer)
}

pub(super) fn counters(path: &Path, roster: &Roster) -> ReadResult<Counters> {
    let bytes = sidecar(&path.with_extension("counters.json"))?;
    let counters = serde_json::from_slice(&bytes).map_err(|_| ReadFailure::Unreadable)?;
    reports::admit_history(&counters, roster).map_err(|_| ReadFailure::Incompatible)?;
    Ok(counters)
}

#[derive(Clone, Copy)]
pub(super) enum Baseline {
    Full,
    Operational,
}

impl Baseline {
    pub(super) fn read(self, path: &Path, roster: &Roster) -> ReadResult<Snapshot> {
        let file = reports::SavedFile::open(path).map_err(|_| ReadFailure::Unreadable)?;
        let mut snapshot = file.read(|bytes| {
            let read = match self {
                Self::Full => reports::decode_saved_snapshot(path, bytes, Some(roster), None),
                Self::Operational => reports::decode_counter_baseline_snapshot(path, bytes),
            };
            read.map_err(|error| ReadFailure::snapshot(&error, bytes))
        })?;
        reports::admit_history(&snapshot, roster).map_err(|_| ReadFailure::Incompatible)?;
        if matches!(self, Self::Full) {
            snapshot.render_recorded_messages();
        }
        Ok(snapshot)
    }
}
