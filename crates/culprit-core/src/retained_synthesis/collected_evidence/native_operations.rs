//! Native projections of a sealed operational capture for snapshot analysis, finding references and archive windows.
use crate::evidence::EvidenceCapture;
use crate::evidence::NativeProjection;
use crate::synthesis_operational::OperationalProjector;
use crate::{
    DerivedQuery, Finding, LocalCaptureAnalysisKind, LocalSnapshotReport, SnapshotDraft as Snapshot, WindowTelemetry,
    telemetry::*,
};
use culprit_check_kit::Contributions;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::{Engine, Result, SourceId};
use culprit_protocol::{OperationalRows, OperationalWindow};
use std::sync::Arc;

pub use culprit_protocol::MeaningKey;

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
    fn populate(&self, read: &CapturedOperationalRead, snapshot: &mut Snapshot) -> Result<()>;
    fn includes(&self, row: &TelemetryRecord, finding: &Finding) -> bool;
    fn representative(
        &self,
        original: &dyn OriginalProjection<NativeProjection>,
        finding: &Finding,
    ) -> Result<Option<DerivedQuery>>;
    fn append_window(
        &self,
        capture: &EvidenceCapture,
        original: DiagnosticCaptureRef,
        window: &mut WindowTelemetry,
    ) -> Result<()>;
}

fn meaning_key(source: &CollectionDescription) -> Result<Option<MeaningKey>> {
    let Some(snapshot) = source.observation.snapshot() else { return Ok(None) };
    Ok(Some(MeaningKey {
        owner: source.target.engine(),
        stream: snapshot.dataset.stream(),
        dataset: snapshot.dataset.qualified_name()?,
        source: SourceId::parse(&source.source)?,
    }))
}

/// The host builds the registry from its installed owner declarations before issuing any analysis.
#[derive(Default)]
pub struct NativeMeaning {
    entries: Vec<(MeaningKey, std::sync::Arc<dyn OperationalProjection>)>,
}

/// Install the composition root's declared operational meaning.
pub fn register_declared(meaning: &mut NativeMeaning, roster: Arc<culprit_model::Roster>) -> Result<()> {
    if let Some((key, projection)) = crate::synthesis_operational::OperationalFacts::declared_meaning(roster)? {
        meaning.register(key, Arc::new(Projection(projection)))?;
    }
    Ok(())
}

impl NativeMeaning {
    pub fn register(&mut self, key: MeaningKey, meaning: std::sync::Arc<dyn OperationalProjection>) -> Result<()> {
        if self.entries.iter().any(|(registered, _)| *registered == key) {
            return Err(DeliveryProblem::Conflict.error());
        }
        self.entries.push((key, meaning));
        Ok(())
    }

    pub(crate) fn for_original(&self, source: &CollectionDescription) -> Result<Option<&dyn OperationalProjection>> {
        if self.entries.is_empty() {
            return Ok(None);
        }
        let Some(key) = meaning_key(source)? else { return Ok(None) };
        Ok(self.entries.iter().find(|(registered, _)| *registered == key).map(|(_, meaning)| meaning.as_ref()))
    }
}

pub fn for_source(source: &CollectionDescription) -> Option<Projection<&'static OperationalProjector>> {
    crate::synthesis_operational::OperationalFacts::recorded_meaning(source).map(Projection)
}

pub struct Projection<P>(P);

struct OriginalRows<'a>(&'a dyn OriginalProjection<NativeProjection>);

impl OperationalRows<TelemetryRecord> for OriginalRows<'_> {
    fn rows(&self) -> Box<dyn Iterator<Item = &TelemetryRecord> + '_> {
        Box::new(self.0.records().iter().map(|row| &row.row().record))
    }

    fn reference(&self, position: usize) -> Result<DiagnosticEvidenceRef> {
        self.0.reference(position)
    }
}

impl<P: std::ops::Deref<Target = OperationalProjector> + Send + Sync> Projection<P> {
    pub fn append_window(
        &self,
        capture: &EvidenceCapture,
        original: DiagnosticCaptureRef,
        window: &mut WindowTelemetry,
    ) -> Result<()> {
        self.0.append_window(
            OperationalWindow {
                source: capture.source(),
                original,
                rows: Box::new(capture.records().iter().map(|record| &record.row().record)),
                read_complete: capture.is_read_complete(),
            },
            window,
        )
    }
}

impl<P: std::ops::Deref<Target = OperationalProjector> + Send + Sync> OperationalProjection for Projection<P> {
    fn populate(&self, read: &CapturedOperationalRead, snapshot: &mut Snapshot) -> Result<()> {
        self.0.populate(read, snapshot)
    }

    fn includes(&self, row: &TelemetryRecord, finding: &Finding) -> bool {
        self.0.includes(row, finding)
    }

    fn representative(
        &self,
        original: &dyn OriginalProjection<NativeProjection>,
        finding: &Finding,
    ) -> Result<Option<DerivedQuery>> {
        self.0.representative(&OriginalRows(original), finding)
    }

    fn append_window(
        &self,
        capture: &EvidenceCapture,
        original: DiagnosticCaptureRef,
        window: &mut WindowTelemetry,
    ) -> Result<()> {
        self.append_window(capture, original, window)
    }
}
