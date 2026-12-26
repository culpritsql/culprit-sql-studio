//! Lend a capture to the engine that owns it, which makes a report of it. Whoever asks has a kind, and learns no name.

use super::{SingleSource, VerifiedOperationalRead, invalid};
use crate::{
    EngineReport, EngineReportKind, Observation, SnapshotDraft,
    evidence::NativeProjection,
    facts::EngineFact,
    retained_synthesis::{RetainedAccess, remap_integrity},
    telemetry::{CapturedOperationalRead, CollectionDescription, NativeDataset},
};
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::{Error, Result, engine_access::EngineAccess, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{
    DiagnosticCaptureRef, require_capture_owner,
    saved_report::{Keep, SavedRead},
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
        lend(&read.description, &read.origin.capture, &read.observations, read.read_complete, only)
    })
}

pub(in crate::retained_synthesis) fn explain_original(
    kind: EngineReportKind,
    original: &NativeProjection<'_>,
    access: RetainedAccess<'_>,
) -> Result<EngineReport> {
    let rows = CapturedRows::verified_points(original).map_err(broken)?;
    let access = SingleSource::admit_original(original, access.owner(), access.roster())?;
    explain(kind, original.source(), access, |only| {
        let rows = rows.into_iter().map(|(_, row)| row);
        lend(original.source(), original.original(), rows, original.is_read_complete(), only)
    })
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

fn lend<'a>(
    source: &'a CollectionDescription,
    capture: &'a DiagnosticCaptureRef,
    rows: impl IntoIterator<Item = &'a Observation>,
    complete: bool,
    only: Option<&[&str]>,
) -> Result<SavedRead<'a, EngineFact, NativeDataset>> {
    // The header can name an engine too, and nobody has asked it about a capture without a row.
    require_capture_owner(source, &source.target.engine())?;
    SavedRead::lend(source, capture, source.recorded_scope(), rows, |row| row.body.engine_fact(), complete, only)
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
    let rows: Vec<_> = rows.into_iter().collect();
    explain(kind, source, EngineAccess::admitted(owner), |only| lend(source, &capture, rows, complete, only))
}

fn broken(cause: Error) -> Error {
    remap_integrity(&cause, |error| locate_error!(error))
}
