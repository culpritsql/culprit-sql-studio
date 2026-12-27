//! Lend a capture to the engine that owns it, which makes a report of it. Whoever asks has a kind, and learns no name.

use super::{SnapshotEnvelope as _, VerifiedOperationalRead, admit_declared, admit_originals_in, invalid};
use crate::{
    EngineReport, EngineReportKind, Observation, SnapshotDraft,
    evidence::{EvidenceCapture, NativeProjection},
    facts::EngineFact,
    retained_synthesis::{RetainedAccess, collected_resources::KeyedRow, remap_integrity},
    telemetry::{
        self, CapturedHistoryRead, CapturedOperationalRead, CollectionDescription, EngineInterval, NativeDataset,
        ResourceSampleRecord, SnapshotDataset, TelemetryRecord,
    },
};
use culprit_evidence::original_projection::{references::ReferencedRows, state::CapturedRows};
use culprit_model::{
    Error, MeasurementScope, Result, engine_access::EngineAccess, error_detail::DeliveryProblem, locate_error,
};
use culprit_protocol::{
    DiagnosticCaptureRef, ObservedSample, ObservedSourceId, TelemetryStream,
    captured_snapshot::CapturedPopulation as _,
    own_rows::SharedBody,
    require_capture_owner,
    saved_report::{Keep, LentRow, ReadBody, SavedHistory, SavedRead},
    settings::SettingObservation,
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
    explain_captured(kind, read, access)?;
    Ok(keep)
}

/// Check the rows against their receipt first. Whoever hands over such a read may have changed it.
pub(crate) fn explain_captured(
    kind: EngineReportKind,
    read: &CapturedOperationalRead,
    access: EngineAccess,
) -> Result<EngineReport> {
    read.verified_rows()?;
    explain_read(kind, read, access)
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
    // Only its own report accepts the dataset of a registered read.
    let admitted = || admit_declared(original, access.owner(), access.roster()).map(|(access, _)| access);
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
        Some(TelemetryStream::SettingObservations) => {
            let rows = CapturedRows::<SettingObservation>::verified_points(original).map_err(broken)?;
            let rows: Vec<_> = rows.into_iter().map(|(_, row)| row).collect();
            explain_settings(kind, source, capture, &rows, complete, admitted()?)
        }
        _ => Err(DeliveryProblem::UnsupportedSchema.error()),
    }
}

fn explain_settings(
    kind: EngineReportKind,
    source: &CollectionDescription,
    capture: &DiagnosticCaptureRef,
    rows: &[&SettingObservation],
    complete: bool,
    access: EngineAccess,
) -> Result<EngineReport> {
    let sources: Vec<_> = rows.iter().map(|row| ObservedSourceId::new(&row.source)).collect();
    let rows = rows.iter().zip(&sources).map(|(row, source)| LentRow {
        sample: ObservedSample::plain(source, &row.name, row.scope),
        body: Some(ReadBody::Shared(SharedBody::Setting(row))),
    });
    explain(kind, source, access, |only| lend(source, capture, rows, complete, only))
}

/// A whole history that a server keeps itself, from the machine that still holds its capture.
pub fn explain_history(
    kind: EngineReportKind,
    read: &CapturedHistoryRead,
    access: EngineAccess,
) -> Result<EngineReport> {
    let rows = read.verified_population()?.into_rows();
    explain_intervals(kind, &read.description, access, rows, read.read_complete)
}

/// The same history from the archive. Its stream holds nothing but its intervals.
pub(in crate::retained_synthesis) fn explain_original_history(
    kind: EngineReportKind,
    original: &NativeProjection<'_>,
    access: RetainedAccess<'_>,
) -> Result<EngineReport> {
    let source = original.source();
    admit_originals_in(&[original], access.roster())?;
    let owner = source.admitted_access(access.owner(), access.roster())?;
    let history = source.observation.samples().ok_or_else(|| locate_error!(invalid()))?;
    let declared = history.expected_records();
    let rows = ReferencedRows::bind(original, TelemetryStream::ResourceSamples, declared, |row| match &row.record {
        TelemetryRecord::ResourceSample(ResourceSampleRecord::Engine(interval)) => Ok(interval),
        _ => Err(locate_error!(invalid())),
    })?;
    if original.selected_streams().count() != 1 || rows.entries().len() != original.records().len() {
        return Err(locate_error!(invalid()));
    }
    let complete = rows.is_read_complete();
    let rows = source.validate_population(rows.entries().iter().map(|(row, _)| *row), complete).map_err(broken)?;
    explain_intervals(kind, source, owner, rows, complete)
}

fn explain_intervals(
    kind: EngineReportKind,
    source: &CollectionDescription,
    access: EngineAccess,
    rows: Vec<&EngineInterval>,
    complete: bool,
) -> Result<EngineReport> {
    let history = kind.history().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    history.accepts(&source.target)?;
    access.require_owner(&history.engine)?;
    let scope = source.recorded_scope().ok_or_else(|| locate_error!(invalid()))?;
    history.explain(&SavedHistory { source: &source.source, scope, rows, complete }).map_err(broken)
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
        TelemetryStream::SettingObservations => CapturedRows::<SettingObservation>::declared_snapshot(capture, dataset),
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
    saved.accepts(&source.target, header)?;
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

/// What an engine says about rows that a test holds, as if they were read from a saved capture. Every reader of one
/// checks each row before it lends them.
#[cfg(any(test, feature = "test-support"))]
pub fn explain_rows<'a>(
    kind: EngineReportKind,
    source: &CollectionDescription,
    rows: impl IntoIterator<Item = &'a Observation>,
    complete: bool,
) -> Result<EngineReport> {
    let owner = crate::telemetry::fixture::fixture_engine(source.target.engine());
    let (capture, rows) = (rows_of_a_test(), rows.into_iter().collect::<Vec<_>>());
    if !rows.iter().all(|row| row.is_valid_sample_for(&source.target.engine())) {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    explain(kind, source, EngineAccess::admitted(owner), |only| lend(source, &capture, stored(rows), complete, only))
}

/// The same for settings.
#[cfg(any(test, feature = "test-support"))]
pub fn explain_setting_rows(
    kind: EngineReportKind,
    source: &CollectionDescription,
    rows: &[SettingObservation],
    complete: bool,
) -> Result<EngineReport> {
    let access = EngineAccess::admitted(crate::telemetry::fixture::fixture_engine(source.target.engine()));
    explain_settings(kind, source, &rows_of_a_test(), &rows.iter().collect::<Vec<_>>(), complete, access)
}

#[cfg(any(test, feature = "test-support"))]
fn rows_of_a_test() -> DiagnosticCaptureRef {
    DiagnosticCaptureRef {
        capture: culprit_model::CaptureIdentity { observation_id: "rows-of-a-test".into(), revision: None },
        manifest_sha256: Default::default(),
        source_scope_id: String::new(),
    }
}

fn broken(cause: Error) -> Error {
    remap_integrity(&cause, |error| locate_error!(error))
}
