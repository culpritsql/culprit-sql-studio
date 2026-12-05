//! Native projections of a sealed operational capture for snapshot analysis, finding references and archive windows.
use crate::evidence::EvidenceCapture;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::checks_synthesis::explanations::Explanation;
use crate::{
    DerivedQuery, Finding, LocalCaptureAnalysisKind, LocalSnapshotReport, SnapshotDraft as Snapshot, WindowTelemetry,
    telemetry::*,
};
use culprit_check_kit::Contributions;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::{Engine, Result, Roster, SourceId};
use std::sync::Arc;

pub use culprit_protocol::MeaningKey;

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
    fn representative(
        &self,
        original: &dyn OriginalProjection<NativeProjection>,
        finding: &Finding,
    ) -> Result<Option<DerivedQuery>>;
    fn accepts_original(&self, _source: &CollectionDescription, _record: &TelemetryRecord) -> bool {
        true
    }
    fn explain_original(
        &self,
        _original: &dyn OriginalProjection<NativeProjection>,
        _position: usize,
    ) -> Result<Option<Explanation>> {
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

pub(crate) struct OperationalRegistration {
    pub(crate) claims: fn(&MeaningKey) -> Result<bool>,
    pub(crate) projection: &'static dyn OperationalProjection,
    pub(crate) check_description: fn(&CollectionDescription) -> Result<()>,
    pub(crate) check_record: fn(&CollectionDescription, &TelemetryRecord) -> Result<()>,
}

static BUILTIN_OPERATIONAL_READS: &[OperationalRegistration] = &[crate::engines::CLICKHOUSE_OPERATIONAL_READ];

fn meaning_key(source: &CollectionDescription) -> Result<Option<MeaningKey>> {
    let Some(snapshot) = source.observation.snapshot() else { return Ok(None) };
    Ok(Some(MeaningKey {
        owner: source.target.engine(),
        stream: snapshot.dataset.stream(),
        dataset: snapshot.dataset.qualified_name()?,
        source: SourceId::parse(&source.source)?,
    }))
}

pub(crate) fn declared_meaning(source: &CollectionDescription) -> Result<Option<&'static dyn OperationalProjection>> {
    let Some(key) = meaning_key(source)? else { return Ok(None) };
    builtin_projection(&key)
}

fn builtin_projection(key: &MeaningKey) -> Result<Option<&'static dyn OperationalProjection>> {
    Ok(builtin_registration(key)?.map(|registration| registration.projection))
}

fn builtin_registration(key: &MeaningKey) -> Result<Option<&'static OperationalRegistration>> {
    for registration in BUILTIN_OPERATIONAL_READS {
        if (registration.claims)(key)? {
            return Ok(Some(registration));
        }
    }
    Ok(None)
}

/// One declared read, selected from the same registration as retained meaning.
pub struct DeclaredOperationalCapture<'a> {
    registration: &'static OperationalRegistration,
    source: &'a CollectionDescription,
}

impl<'a> DeclaredOperationalCapture<'a> {
    pub fn admit(source: &'a CollectionDescription, owner: Engine) -> Result<Option<Self>> {
        crate::EngineAccess::admitted(owner).require_owner(source.target.engine())?;
        if source.observation.snapshot().is_none_or(|header| header.dataset != SnapshotDataset::Operational) {
            return Ok(None);
        }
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

/// The host can register additional operational meanings. Built-ins own their exact keys.
#[derive(Default)]
pub struct NativeMeaning {
    entries: Vec<(MeaningKey, Arc<dyn OperationalProjection>)>,
}

impl NativeMeaning {
    pub fn register(&mut self, key: MeaningKey, meaning: Arc<dyn OperationalProjection>) -> Result<()> {
        if self.for_key(&key)?.is_some() {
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
