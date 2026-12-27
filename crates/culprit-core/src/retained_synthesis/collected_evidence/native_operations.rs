//! Reads whose capture is a report of its own.

use crate::telemetry::publication::SelectedContext;
use crate::telemetry::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{Engine, Result, SourceId};
use culprit_protocol::MeaningKey;

pub(crate) type CaptureRegistration =
    culprit_protocol::RetainedRead<CollectionDescription, TelemetryRecord, SelectedReport>;

/// A selected original can yield its own report without contributing to the current scan.
#[derive(Clone, Copy)]
pub(crate) struct SelectedReport {
    pub source: &'static str,
    pub publish: fn(&CollectionDescription) -> Result<SelectedContext<'_>>,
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

pub(crate) fn check_declared_row(source: &CollectionDescription, record: &TelemetryRecord) -> Result<()> {
    if let Some(read) = DeclaredCapture::from_description(source)? {
        return read.check_record(record);
    }
    Ok(())
}

pub(crate) fn selected_publication(source: &CollectionDescription) -> Result<Option<SelectedContext<'_>>> {
    let Some(read) = DeclaredCapture::from_description(source)? else { return Ok(None) };
    (read.registration.meaning.publish)(source).map(Some)
}
