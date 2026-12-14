//! Native projections of a sealed operational capture for snapshot analysis, finding references and archive windows.

use crate::evidence::EvidenceCapture;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::explanations::Explanation;
use crate::telemetry::publication::SelectedContext;
use crate::{
    Finding, LocalCaptureAnalysisKind, LocalSnapshotReport, SnapshotDraft as Snapshot, WindowTelemetry, telemetry::*,
};
use culprit_check_kit::Contributions;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{Engine, Result, Roster, SourceId};
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::derived_diagnosis::DerivedQuery;
use culprit_protocol::settings::SettingObservation;
use std::sync::Arc;

use culprit_protocol::MeaningKey;

/// An authenticated, structurally qualified contribution, applied only after roster admission.
pub type QualifiedWindowProjection = Box<dyn FnOnce(&mut WindowTelemetry) + Send>;

pub trait OperationalProjection: Send + Sync {
    fn contributions(&self, _read: &CapturedOperationalRead) -> Result<Contributions> {
        Ok(Contributions::default())
    }
    fn local_report(
        &self,
        _kind: LocalCaptureAnalysisKind,
        _read: &CapturedOperationalRead,
        _owner: Engine,
    ) -> Result<Option<LocalSnapshotReport>> {
        Ok(None)
    }
    fn populate(&self, read: &CapturedOperationalRead, snapshot: &mut Snapshot, roster: &Roster) -> Result<()>;
    fn includes(&self, row: &TelemetryRecord, finding: &Finding) -> bool;
    fn representative(&self, original: &NativeProjection<'_>, finding: &Finding) -> Result<Option<DerivedQuery>>;
    fn accepts_original(&self, _source: &CollectionDescription, _record: &TelemetryRecord) -> bool {
        true
    }
    fn explain_original(&self, _original: &NativeProjection<'_>, _position: usize) -> Result<Option<Explanation>> {
        Ok(None)
    }
    fn qualify_window(
        &self,
        _capture: &EvidenceCapture,
        _original: DiagnosticCaptureRef,
    ) -> Result<Option<QualifiedWindowProjection>> {
        Ok(None)
    }
}

type CatalogProjection =
    fn(&mut super::catalogs::CatalogContext, &StateSnapshotDescription, u16, &NativeProjection<'_>) -> Result<bool>;

type CatalogSection =
    fn(&CollectionDescription, &[&TelemetryRecord], bool) -> Result<Option<culprit_model::GenericSection>>;
type SettingProjection = fn(&SettingObservation, bool) -> Result<Option<culprit_model::catalog::Setting>>;

pub(crate) type CaptureRegistration =
    culprit_protocol::RetainedRead<CollectionDescription, TelemetryRecord, ReadProjection>;

/// A selected original can yield its own report without contributing to the current scan.
#[derive(Clone, Copy)]
pub(crate) enum ReadProjection {
    Operational(&'static dyn OperationalProjection),
    Selected {
        source: &'static str,
        check_sample: fn(&CollectionDescription, &crate::Observation) -> Result<()>,
        kind: LocalCaptureAnalysisKind,
        publish: fn(&CollectionDescription) -> Result<SelectedContext<'_>>,
        project: fn(&CapturedOperationalRead) -> Result<LocalSnapshotReport>,
    },
    Catalog {
        project: CatalogProjection,
        section: CatalogSection,
        setting: SettingProjection,
    },
}

static BUILTIN_READS: &[CaptureRegistration] = &[
    crate::engines::CLICKHOUSE_OPERATIONAL_READ,
    crate::engines::mssql::suspect_pages::REGISTRATION,
    crate::engines::sqlite::SQLITE_WAL_READ,
    crate::engines::sqlite::SQLITE_FILE_READ,
];

fn meaning_key(source: &CollectionDescription) -> Result<Option<MeaningKey>> {
    let Some(dataset) = source.observation.snapshot_dataset() else {
        // A selected snapshot's source cannot be repurposed as an unrelated history.
        if BUILTIN_READS.iter().any(|registration| {
            matches!(registration.meaning, ReadProjection::Selected { source: reserved, .. } if source.source == reserved)
        }) {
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

pub(crate) fn declared_meaning(source: &CollectionDescription) -> Result<Option<&'static dyn OperationalProjection>> {
    let Some(key) = meaning_key(source)? else { return Ok(None) };
    builtin_projection(&key)
}

fn builtin_projection(key: &MeaningKey) -> Result<Option<&'static dyn OperationalProjection>> {
    Ok(match builtin_registration(key)?.map(|registration| registration.meaning) {
        Some(ReadProjection::Operational(projection)) => Some(projection),
        _ => None,
    })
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
    let meaning = DeclaredCapture::from_description(source)?.map(|read| read.registration.meaning);
    let Some(ReadProjection::Selected { check_sample, .. }) = meaning else {
        return Err(culprit_model::locate_error!(DeliveryProblem::Integrity.error()));
    };
    check_sample(source, row)
}

pub(crate) fn check_declared_row(source: &CollectionDescription, record: &TelemetryRecord) -> Result<()> {
    let declared = DeclaredCapture::from_description(source)?;
    if let Some(read) = &declared
        && matches!(read.registration.meaning, ReadProjection::Selected { .. })
    {
        return read.check_record(record);
    }
    if matches!(record, TelemetryRecord::Operational(row) if matches!(row.body, crate::ObservationBody::DeclaredSample(_)))
    {
        return Err(culprit_model::locate_error!(
            culprit_protocol::CollectionStop::InvalidPage.error(),
            "telemetry.export.declared_sample_matches_source"
        ));
    }
    if let Some(read) = declared
        && read.registration.plain_records
    {
        read.check_record(record)?;
    }
    Ok(())
}

pub(crate) fn selected_publication(source: &CollectionDescription) -> Result<Option<SelectedContext<'_>>> {
    let Some(read) = DeclaredCapture::from_description(source)? else { return Ok(None) };
    let ReadProjection::Selected { publish, .. } = read.registration.meaning else { return Ok(None) };
    publish(source).map(Some)
}

/// Only selected-report declarations can use this path. They do not populate a scan or imply scan coverage.
pub(crate) fn project_selected_report(
    read: &CapturedOperationalRead,
    requested: Option<LocalCaptureAnalysisKind>,
) -> Result<Option<LocalSnapshotReport>> {
    let Some(declared) = DeclaredCapture::from_description(&read.description)? else { return Ok(None) };
    let ReadProjection::Selected { kind, project, .. } = declared.registration.meaning else { return Ok(None) };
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

pub(super) fn project_declared_catalog(
    context: &mut super::catalogs::CatalogContext,
    native: &StateSnapshotDescription,
    input: u16,
    original: &NativeProjection<'_>,
) -> Result<bool> {
    let Some(read) = DeclaredCapture::from_description(original.source())? else { return Ok(false) };
    let ReadProjection::Catalog { project, .. } = read.registration.meaning else { return Ok(false) };
    read.check_description()?;
    project(context, native, input, original)
}

/// Present the authenticated native point supplied by the existing local or warehouse reader.
pub fn catalog_section_in<'a>(
    source: &CollectionDescription,
    records: impl IntoIterator<Item = &'a ExportedRecord>,
    read_complete: bool,
    roster: &Roster,
    owner: Engine,
) -> Result<Option<culprit_model::GenericSection>> {
    roster.admit_value(source)?;
    let Some(read) = DeclaredCapture::admit(source, owner)? else { return Ok(None) };
    let ReadProjection::Catalog { section: project, .. } = read.registration.meaning else { return Ok(None) };
    read.check_description()?;
    let records = records.into_iter().collect::<Vec<_>>();
    culprit_evidence::original_projection::validate_native_records(source, records.iter().copied())?;
    culprit_evidence::original_projection::admit_records_in(source, records.iter().copied(), roster)?;
    let rows = records.iter().map(|record| &record.record).collect::<Vec<_>>();
    project(source, &rows, read_complete)
}

pub(crate) fn project_declared_setting(
    source: &CollectionDescription,
    setting: &SettingObservation,
    for_checks: bool,
) -> Result<Option<Option<culprit_model::catalog::Setting>>> {
    let Some(read) = DeclaredCapture::from_description(source)? else { return Ok(None) };
    let ReadProjection::Catalog { setting: project, .. } = read.registration.meaning else { return Ok(None) };
    read.check_description()?;
    project(setting, for_checks).map(Some)
}

/// The host can register additional operational meanings. Built-ins own their exact keys.
#[derive(Default)]
pub struct NativeMeaning {
    entries: Vec<(MeaningKey, Arc<dyn OperationalProjection>)>,
}

impl NativeMeaning {
    pub fn register(&mut self, key: MeaningKey, meaning: Arc<dyn OperationalProjection>) -> Result<()> {
        if builtin_registration(&key)?.is_some() || self.entries.iter().any(|(registered, _)| *registered == key) {
            return Err(DeliveryProblem::Conflict.error());
        }
        self.entries.push((key, meaning));
        Ok(())
    }

    pub(crate) fn for_original(&self, source: &CollectionDescription) -> Result<Option<&dyn OperationalProjection>> {
        let Some(key) = meaning_key(source)? else { return Ok(None) };
        self.for_key(&key)
    }

    fn for_key(&self, key: &MeaningKey) -> Result<Option<&dyn OperationalProjection>> {
        if let Some(projection) = builtin_projection(key)? {
            return Ok(Some(projection));
        }
        Ok(self.entries.iter().find(|(registered, _)| registered == key).map(|(_, meaning)| meaning.as_ref()))
    }
}
