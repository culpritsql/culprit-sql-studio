//! Lend a capture to the engine that owns it, which makes a report of it. Whoever asks has a kind, and learns no name.

use super::{SingleSource, VerifiedOperationalRead, invalid};
use crate::{
    EngineReport, EngineReportKind, Observation, SnapshotDraft,
    evidence::{EvidenceCapture, NativeProjection},
    facts::EngineFact,
    retained_synthesis::{RetainedAccess, collected_resources::KeyedRow, remap_integrity},
    telemetry::{self, CapturedOperationalRead, CollectionDescription, NativeDataset, SnapshotDataset},
};
use culprit_evidence::original_projection::state::{CapturedRows, SnapshotRow};
use culprit_model::{
    Error, MeasurementScope, Result, engine_access::EngineAccess, error_detail::DeliveryProblem, locate_error,
};
use culprit_protocol::{
    DiagnosticCaptureRef, ObservedSample, ObservedSourceId, TelemetryStream, require_capture_owner,
    saved_report::{Keep, LentRow, ReadBody, SavedRead},
};

/// The local reader has already checked the receipt and the rows.
pub(super) fn explain_local(
    kind: EngineReportKind,
    read: &VerifiedOperationalRead,
    access: EngineAccess,
) -> Result<EngineReport> {
    explain_read(kind, read.as_read(), access)
}

/// How a later scan keeps this capture. One that can't make its own report is refused before a scan holds it.
pub fn keep_original(
    kind: EngineReportKind,
    read: &CapturedOperationalRead,
    access: EngineAccess,
) -> Result<Keep<SnapshotDraft, CapturedOperationalRead>> {
    let unsupported = || DeliveryProblem::UnsupportedSchema.error();
    let header = read.description.observation.snapshot().ok_or_else(unsupported)?;
    let (saved, keep) = (kind.saved().ok_or_else(unsupported)?, kind.keep(header.dataset).ok_or_else(unsupported)?);
    access.require_owner(&saved.engine)?;
    read.verified_rows()?;
    explain_read(kind, read, access)?;
    Ok(keep)
}

fn explain_read(kind: EngineReportKind, read: &CapturedOperationalRead, access: EngineAccess) -> Result<EngineReport> {
    explain(kind, &read.description, access, |only| {
        lend(&read.description, &read.origin.capture, stored(&read.observations), read.read_complete, only)
    })
}

pub(in crate::retained_synthesis) fn explain_original(
    kind: EngineReportKind,
    original: &NativeProjection<'_>,
    access: RetainedAccess<'_>,
) -> Result<EngineReport> {
    let source = original.source();
    let (capture, complete) = (original.original(), original.is_read_complete());
    let admitted = || SingleSource::admit_original(original, access.owner(), access.roster());
    match source.observation.snapshot().map(|header| header.dataset.stream()) {
        Some(TelemetryStream::OperationalSamples) => {
            let rows = CapturedRows::<Observation>::verified_points(original).map_err(broken)?;
            let rows = stored(rows.into_iter().map(|(_, row)| row));
            explain(kind, source, admitted()?, |only| lend(source, capture, rows, complete, only))
        }
        Some(TelemetryStream::TuningObservations) => {
            let rows = CapturedRows::<telemetry::TuningObservation>::verified_points(original).map_err(broken)?;
            let envelopes = envelopes(rows.iter().map(|(_, row)| *row))?;
            let rows = rows.iter().zip(&envelopes).map(|((_, row), (source, key))| LentRow {
                // What such a row says is a setting of the database that was read.
                sample: ObservedSample::plain(source, key, MeasurementScope::Database),
                body: Some(ReadBody::Own(row.fact())),
            });
            explain(kind, source, admitted()?, |only| lend(source, capture, rows, complete, only))
        }
        _ => Err(DeliveryProblem::UnsupportedSchema.error()),
    }
}

/// The source and the key that a report names a row by, for rows that keep none.
fn envelopes<'a, Row: KeyedRow + 'a>(
    rows: impl IntoIterator<Item = &'a Row>,
) -> Result<Vec<(ObservedSourceId, String)>> {
    let named = |row: &'a Row| Some((ObservedSourceId::new(row.source_name()), row.valid_key()?));
    rows.into_iter().map(|row| named(row).ok_or_else(|| locate_error!(invalid()))).collect()
}

/// Whether the capture was asked for this dataset, and for the rows that its reports are made from.
pub(in crate::retained_synthesis) fn require_dataset(
    capture: &EvidenceCapture,
    dataset: SnapshotDataset,
) -> Result<()> {
    match dataset.stream() {
        TelemetryStream::OperationalSamples => CapturedRows::<Observation>::declared_snapshot(capture, dataset),
        TelemetryStream::TuningObservations => {
            CapturedRows::<telemetry::TuningObservation>::declared_snapshot(capture, dataset)
        }
        _ => Err(DeliveryProblem::UnsupportedSchema.error()),
    }
    .map(|_| ())
}

fn explain<'a>(
    kind: EngineReportKind,
    source: &'a CollectionDescription,
    access: EngineAccess,
    read: impl FnOnce(Option<&[&str]>) -> Result<SavedRead<'a, EngineFact, NativeDataset>>,
) -> Result<EngineReport> {
    let saved = kind.saved().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    saved.accepts(&source.target, &header.dataset)?;
    access.require_owner(&saved.engine)?;
    read(saved.only_sources()).and_then(|read| saved.explain(&read)).map_err(broken)
}

fn stored<'a>(rows: impl IntoIterator<Item = &'a Observation>) -> impl Iterator<Item = LentRow<'a, EngineFact>> {
    rows.into_iter().map(|row| LentRow::stored(row, row.body.engine_fact()))
}

fn lend<'a>(
    source: &'a CollectionDescription,
    capture: &'a DiagnosticCaptureRef,
    rows: impl IntoIterator<Item = LentRow<'a, EngineFact>>,
    complete: bool,
    only: Option<&[&str]>,
) -> Result<SavedRead<'a, EngineFact, NativeDataset>> {
    // The header can name an engine too, and nobody has asked it about a capture without a row.
    require_capture_owner(source, &source.target.engine())?;
    SavedRead::lend(source, capture, source.recorded_scope(), rows, complete, only)
}

/// What an engine says about rows that a test holds, as if they were read from a saved capture.
#[cfg(any(test, feature = "test-support"))]
pub fn explain_rows<'a>(
    kind: EngineReportKind,
    source: &CollectionDescription,
    rows: impl IntoIterator<Item = &'a Observation>,
    complete: bool,
) -> Result<EngineReport> {
    let capture = DiagnosticCaptureRef {
        capture: culprit_model::CaptureIdentity { observation_id: "rows-of-a-test".into(), revision: None },
        manifest_sha256: Default::default(),
        source_scope_id: String::new(),
    };
    let owner = crate::telemetry::fixture::fixture_engine(source.target.engine());
    explain(kind, source, EngineAccess::admitted(owner), |only| lend(source, &capture, stored(rows), complete, only))
}

fn broken(cause: Error) -> Error {
    remap_integrity(&cause, |error| locate_error!(error))
}
