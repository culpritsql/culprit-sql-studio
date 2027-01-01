//! Lend a capture to the engine that owns it, which makes a report of it. Whoever asks has a kind, and learns no name.

use super::{SingleSource, SnapshotEnvelope as _, VerifiedOperationalRead, admit_originals_in, invalid};
use crate::{
    EngineReport, EngineReportKind, Observation, SnapshotDraft,
    engines::remote_reads::RemoteReadStatistics,
    evidence::{EvidenceCapture, NativeProjection},
    facts::EngineFact,
    retained_synthesis::{RetainedAccess, collected_resources::KeyedRow, remap_integrity},
    telemetry::{
        self, CapturedHistoryRead, CapturedOperationalRead, CapturedPoolSettingsRead, CollectionDescription,
        EngineInterval, NativeDataset, ResourceSampleRecord, SnapshotDataset, TelemetryRecord,
    },
};
use culprit_evidence::original_projection::{references::ReferencedRows, state::CapturedRows};
use culprit_model::{
    Error, MeasurementScope, Result, engine_access::EngineAccess, error_detail::DeliveryProblem, locate_error,
};
use culprit_protocol::{
    DiagnosticCaptureRef, ObservedSample, ObservedSourceId, TelemetryStream,
    captured_snapshot::{CapturedPopulation as _, history::definitions::QueryDefinitionEvidence},
    own_rows::SharedBody,
    require_capture_owner,
    saved_report::{Keep, LentRow, ReadBody, SavedCompanions, SavedHistory, SavedQueryHistory, SavedRead},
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
    let keep = kind.keep(header.dataset).ok_or_else(unsupported)?;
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
    let receipts = read.captured_references()?;
    let rows = read
        .observations
        .iter()
        .zip(receipts)
        .map(|(row, receipt)| LentRow::stored(row, row.body.engine_fact()).with_receipt(receipt));
    explain(kind, &read.description, access, |only| {
        lend(&read.description, &read.origin.capture, rows, read.read_complete, only)
    })
}

/// Check a saved settings read against its receipt, then ask its engine to explain it.
pub fn explain_captured_settings(
    kind: EngineReportKind,
    read: &CapturedPoolSettingsRead,
    access: EngineAccess,
) -> Result<EngineReport> {
    read.verified_rows()?;
    let rows: Vec<_> = read.observations.iter().collect();
    explain_settings(kind, &read.description, &read.origin.capture, &rows, read.read_complete, access)
}

/// How a later scan keeps a settings capture. One that can't make its own report is refused before a scan holds it.
pub fn keep_original_settings(
    kind: EngineReportKind,
    read: &CapturedPoolSettingsRead,
    access: EngineAccess,
) -> Result<Keep<SnapshotDraft, CapturedPoolSettingsRead>> {
    let unsupported = || DeliveryProblem::UnsupportedSchema.error();
    let header = read.description.observation.snapshot().ok_or_else(unsupported)?;
    if header.dataset != SnapshotDataset::Settings {
        return Err(unsupported());
    }
    let keep = kind.keep_settings().ok_or_else(unsupported)?;
    explain_captured_settings(kind, read, access)?;
    Ok(keep)
}

/// Explain a saved query history and its statement definitions through the engine that declares the report.
pub fn explain_query_history<'a>(
    kind: EngineReportKind,
    history: &SavedQueryHistory<'a, '_, CollectionDescription, RemoteReadStatistics>,
    definitions: Option<QueryDefinitionEvidence<'a, CollectionDescription>>,
    access: EngineAccess,
) -> Result<EngineReport> {
    let report = kind.query_history().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    report.accepts(&history.source.target)?;
    access.require_owner(&report.engine)?;
    let companions = SavedCompanions { query_definitions: definitions, ..SavedCompanions::none().with_access(access) };
    report.explain_with(history, &companions).map_err(broken)
}

#[derive(Default)]
pub(in crate::retained_synthesis) struct OriginalScratch {
    envelopes: Vec<(ObservedSourceId, String)>,
    sources: Vec<(ObservedSourceId, SettingObservation)>,
    operational_rows: Vec<(culprit_protocol::DiagnosticEvidenceRef, Observation)>,
    tuning_rows: Vec<telemetry::OwnStateObservation>,
}

pub(in crate::retained_synthesis) fn prepare_original_scratch(
    original: &NativeProjection<'_>,
) -> Result<OriginalScratch> {
    let mut scratch = OriginalScratch::default();
    match original.source().observation.snapshot().map(|header| header.dataset.stream()) {
        Some(TelemetryStream::OperationalSamples) => {
            let rows = CapturedRows::<Observation>::verified_receipts(original).map_err(broken)?;
            scratch.operational_rows = rows.into_iter().map(|(receipt, row)| (receipt, row.clone())).collect();
        }
        Some(TelemetryStream::TuningObservations) => {
            let rows = CapturedRows::<telemetry::OwnStateObservation>::verified_points(original).map_err(broken)?;
            scratch.envelopes = envelopes(rows.iter().map(|(_, row)| *row))?;
            scratch.tuning_rows = rows.into_iter().map(|(_, row)| row.clone()).collect();
        }
        Some(TelemetryStream::SettingObservations) => {
            let rows = CapturedRows::<SettingObservation>::verified_points(original).map_err(broken)?;
            scratch.sources =
                rows.into_iter().map(|(_, row)| (ObservedSourceId::new(&row.source), row.clone())).collect();
        }
        _ => return Err(DeliveryProblem::UnsupportedSchema.error()),
    }
    Ok(scratch)
}

pub(in crate::retained_synthesis) fn lend_prepared_original<'a>(
    original: &'a NativeProjection<'_>,
    scratch: &'a OriginalScratch,
    only: Option<&[&str]>,
) -> Result<SavedRead<'a, EngineFact, NativeDataset, CollectionDescription>> {
    let source = original.source();
    let (capture, complete) = (original.original(), original.is_read_complete());
    match source.observation.snapshot().map(|header| header.dataset.stream()) {
        Some(TelemetryStream::OperationalSamples) => {
            let rows = scratch
                .operational_rows
                .iter()
                .map(|(receipt, row)| LentRow::stored(row, row.body.engine_fact()).with_receipt(receipt.clone()));
            lend(source, capture, rows, complete, only).map_err(broken)
        }
        Some(TelemetryStream::TuningObservations) => {
            let rows = scratch.tuning_rows.iter().zip(&scratch.envelopes);
            let rows = rows.map(|(row, (source, key))| of_a_state(row, source, key));
            lend(source, capture, rows, complete, only).map_err(broken)
        }
        Some(TelemetryStream::SettingObservations) => {
            let rows = scratch.sources.iter().map(|(source, row)| of_a_setting(row, source));
            lend(source, capture, rows, complete, only).map_err(broken)
        }
        _ => Err(DeliveryProblem::UnsupportedSchema.error()),
    }
}

fn of_a_setting<'a>(row: &'a SettingObservation, source: &'a ObservedSourceId) -> LentRow<'a, EngineFact> {
    LentRow {
        sample: ObservedSample::plain(source, &row.name, row.scope),
        body: Some(ReadBody::Shared(SharedBody::Setting(row))),
        receipt: None,
    }
}

/// What such a row says is a setting of the database that was read.
fn of_a_state<'a>(
    row: &'a telemetry::OwnStateObservation,
    source: &'a ObservedSourceId,
    key: &'a str,
) -> LentRow<'a, EngineFact> {
    LentRow {
        sample: ObservedSample::plain(source, key, MeasurementScope::Database),
        body: Some(ReadBody::Own(row.fact())),
        receipt: None,
    }
}

pub(in crate::retained_synthesis) fn lend_original<'a>(
    original: &'a NativeProjection<'_>,
    scratch: &'a mut OriginalScratch,
    only: Option<&[&str]>,
) -> Result<SavedRead<'a, EngineFact, NativeDataset, CollectionDescription>> {
    *scratch = prepare_original_scratch(original)?;
    lend_prepared_original(original, scratch, only)
}

pub(crate) fn explain_original(
    kind: EngineReportKind,
    original: &NativeProjection<'_>,
    access: RetainedAccess<'_>,
) -> Result<EngineReport> {
    let source = original.source();
    let admitted = SingleSource::admit_original(original, access.owner(), access.roster())?;
    let mut scratch = OriginalScratch::default();
    explain(kind, source, admitted, |only| lend_original(original, &mut scratch, only))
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
    let rows = rows.iter().zip(&sources).map(|(row, source)| of_a_setting(row, source));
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
            CapturedRows::<telemetry::OwnStateObservation>::declared_snapshot(capture, dataset)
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
    read: impl FnOnce(Option<&[&str]>) -> Result<SavedRead<'a, EngineFact, NativeDataset, CollectionDescription>>,
) -> Result<EngineReport> {
    let saved = kind.saved().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let header = source.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    saved.accepts(&source.target, header)?;
    access.require_owner(&saved.engine)?;
    let companions = SavedCompanions::none().with_access(access);
    read(saved.only_sources()).and_then(|read| saved.explain_with(&read, &companions)).map_err(broken)
}

#[cfg(any(test, feature = "test-support"))]
fn stored<'a>(rows: impl IntoIterator<Item = &'a Observation>) -> impl Iterator<Item = LentRow<'a, EngineFact>> {
    rows.into_iter().map(|row| LentRow::stored(row, row.body.engine_fact()))
}

fn lend<'a>(
    source: &'a CollectionDescription,
    capture: &'a DiagnosticCaptureRef,
    rows: impl IntoIterator<Item = LentRow<'a, EngineFact>>,
    complete: bool,
    only: Option<&[&str]>,
) -> Result<SavedRead<'a, EngineFact, NativeDataset, CollectionDescription>> {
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

/// Every report that a complete capture can make, from the rows that a test holds.
#[cfg(any(test, feature = "test-support"))]
pub fn explain_records(
    source: &CollectionDescription,
    records: &[TelemetryRecord],
) -> Vec<(EngineReportKind, Result<EngineReport>)> {
    use culprit_evidence::original_projection::state::SnapshotRow as _;
    let Some(header) = source.observation.snapshot() else { return Vec::new() };
    let access = EngineAccess::admitted(crate::telemetry::fixture::fixture_engine(source.target.engine()));
    let capture = rows_of_a_test();
    let named = |record: &TelemetryRecord| match record {
        TelemetryRecord::Setting(row) => (ObservedSourceId::new(&row.source), String::new()),
        TelemetryRecord::Tuning(row) => (ObservedSourceId::new(row.source_name()), row.valid_key().unwrap_or_default()),
        _ => (ObservedSourceId::new(&source.source), String::new()),
    };
    let names: Vec<_> = records.iter().map(named).collect();
    let rows = || {
        records.iter().zip(&names).filter_map(|(record, (source, key))| match record {
            TelemetryRecord::Operational(row) => Some(LentRow::stored(row, row.body.engine_fact())),
            TelemetryRecord::Setting(row) => Some(of_a_setting(row, source)),
            TelemetryRecord::Tuning(row) => Some(of_a_state(row, source, key)),
            _ => None,
        })
    };
    EngineReportKind::of_captures()
        .filter(|kind| kind.saved().is_some_and(|saved| saved.accepts(&source.target, header).is_ok()))
        .map(|kind| (kind, explain(kind, source, access, |only| lend(source, &capture, rows(), true, only))))
        .collect()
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
