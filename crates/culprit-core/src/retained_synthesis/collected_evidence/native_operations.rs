//! Reads whose capture is a report of its own.

use crate::telemetry::publication::SelectedContext;
use crate::{LocalCaptureAnalysisKind, LocalSnapshotReport, telemetry::*};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{Engine, Result, SourceId};
use culprit_protocol::MeaningKey;

pub(crate) type CaptureRegistration =
    culprit_protocol::RetainedRead<CollectionDescription, TelemetryRecord, SelectedReport>;

/// A selected original can yield its own report without contributing to the current scan.
#[derive(Clone, Copy)]
pub(crate) struct SelectedReport {
    pub source: &'static str,
    pub check_sample: fn(&CollectionDescription, &crate::Observation) -> Result<()>,
    pub kind: LocalCaptureAnalysisKind,
    pub publish: fn(&CollectionDescription) -> Result<SelectedContext<'_>>,
    pub project: fn(&CapturedOperationalRead) -> Result<LocalSnapshotReport>,
}

static BUILTIN_READS: &[CaptureRegistration] = &[crate::engines::mssql::suspect_pages::REGISTRATION];

fn meaning_key(source: &CollectionDescription) -> Result<Option<MeaningKey>> {
    let Some(dataset) = source.observation.snapshot_dataset() else {
        // A selected snapshot's source cannot be repurposed as an unrelated history.
        if BUILTIN_READS.iter().any(|registration| source.source == registration.meaning.source) {
            return Err(culprit_model::locate_error!(DeliveryProblem::Integrity.error()));
        }
        return Ok(None);
    };
    Ok(Some(MeaningKey {
        owner: source.target.engine(),
        stream: dataset.stream(),
        dataset: dataset.qualified_name()?,
        source: SourceId::parse(&source.source)?,
    }))
}

fn builtin_registration(key: &MeaningKey) -> Result<Option<&'static CaptureRegistration>> {
    CaptureRegistration::select(BUILTIN_READS, key)
}

/// One declared read, selected from the same registration as retained meaning.
pub struct DeclaredCapture<'a> {
    registration: &'static CaptureRegistration,
    source: &'a CollectionDescription,
}

impl<'a> DeclaredCapture<'a> {
    pub fn admit(source: &'a CollectionDescription, owner: Engine) -> Result<Option<Self>> {
        culprit_model::engine_access::EngineAccess::admitted(owner).require_owner(source.target.engine())?;
        Self::from_description(source)
    }

    fn from_description(source: &'a CollectionDescription) -> Result<Option<Self>> {
        let Some(key) = meaning_key(source)? else { return Ok(None) };
        Ok(builtin_registration(&key)?.map(|registration| Self { registration, source }))
    }

    pub fn check_description(&self) -> Result<()> {
        (self.registration.check_description)(self.source)
    }

    pub fn check_record(&self, record: &TelemetryRecord) -> Result<()> {
        (self.registration.check_record)(self.source, record)
    }
}

/// A retained population lends an observation directly, without copying its payload into a record.
pub(crate) fn check_declared_sample(source: &CollectionDescription, row: &crate::Observation) -> Result<()> {
    let Some(read) = DeclaredCapture::from_description(source)? else {
        return Err(culprit_model::locate_error!(DeliveryProblem::Integrity.error()));
    };
    (read.registration.meaning.check_sample)(source, row)
}

pub(crate) fn check_declared_row(source: &CollectionDescription, record: &TelemetryRecord) -> Result<()> {
    if let Some(read) = DeclaredCapture::from_description(source)? {
        return read.check_record(record);
    }
    if matches!(record, TelemetryRecord::Operational(row) if matches!(row.body, crate::ObservationBody::DeclaredSample(_)))
    {
        return Err(culprit_model::locate_error!(
            culprit_protocol::CollectionStop::InvalidPage.error(),
            "telemetry.export.declared_sample_matches_source"
        ));
    }
    Ok(())
}

pub(crate) fn selected_publication(source: &CollectionDescription) -> Result<Option<SelectedContext<'_>>> {
    let Some(read) = DeclaredCapture::from_description(source)? else { return Ok(None) };
    (read.registration.meaning.publish)(source).map(Some)
}

/// Only selected-report declarations can use this path. They do not populate a scan or imply scan coverage.
pub(crate) fn project_selected_report(
    read: &CapturedOperationalRead,
    requested: Option<LocalCaptureAnalysisKind>,
) -> Result<Option<LocalSnapshotReport>> {
    let Some(declared) = DeclaredCapture::from_description(&read.description)? else { return Ok(None) };
    let SelectedReport { kind, project, .. } = declared.registration.meaning;
    if requested.is_some_and(|requested| requested != kind)
        || read
            .description
            .observation
            .snapshot()
            .is_none_or(|snapshot| !kind.accepts_snapshot_dataset(snapshot.dataset))
    {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let owner = read.description.target.engine();
    culprit_model::OwnerVisitor::walk(read, &mut |id| *id == owner)
        .map_err(|_| culprit_model::locate_error!(DeliveryProblem::Integrity.error()))?;
    declared.check_description()?;
    let report = project(read)?;
    if report.kind() != kind {
        return Err(culprit_model::locate_error!(DeliveryProblem::Integrity.error()));
    }
    Ok(Some(report))
}
