//! Native projections of a sealed operational capture for snapshot analysis, finding references and archive windows.
use culprit_check_kit::Contributions;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
use culprit_core::{
    DerivedQuery, Finding, LocalCaptureAnalysisKind, LocalSnapshotReport, SnapshotDraft as Snapshot, WindowTelemetry,
    telemetry::*,
};
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::{Engine, EngineId, Result, SourceId};
use culprit_protocol::TelemetryStream;
mod clickhouse;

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

/// The existing original-capture identity selects one meaning. No field is added to the capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeaningKey {
    pub owner: EngineId,
    pub stream: TelemetryStream,
    pub dataset: String,
    pub source: SourceId,
}

impl MeaningKey {
    fn for_description(source: &CollectionDescription) -> Result<Option<Self>> {
        let Some(snapshot) = source.observation.snapshot() else { return Ok(None) };
        Ok(Some(Self {
            owner: source.target.engine(),
            stream: snapshot.dataset.stream(),
            dataset: snapshot.dataset.qualified_name()?,
            source: SourceId::parse(&source.source)?,
        }))
    }
}

/// The host builds the registry from its installed owner declarations before issuing any analysis.
#[derive(Default)]
pub struct NativeMeaning {
    entries: Vec<(MeaningKey, std::sync::Arc<dyn OperationalProjection>)>,
}

/// Install the declared ClickHouse operational meaning for this host's admitted roster.
pub fn register_clickhouse(meaning: &mut NativeMeaning, roster: std::sync::Arc<culprit_model::Roster>) -> Result<()> {
    let owner = culprit_core::engine_ids::CLICKHOUSE;
    if roster.resolve(&owner).is_err() {
        return Ok(());
    }
    let dataset = SnapshotDataset::Operational;
    meaning.register(
        MeaningKey {
            owner,
            stream: dataset.stream(),
            dataset: dataset.qualified_name()?,
            source: SourceId::parse(CLICKHOUSE_OPERATIONAL_SOURCE)?,
        },
        std::sync::Arc::new(clickhouse::Projection::declared(roster)),
    )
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
        let Some(key) = MeaningKey::for_description(source)? else { return Ok(None) };
        Ok(self.entries.iter().find(|(registered, _)| *registered == key).map(|(_, meaning)| meaning.as_ref()))
    }
}

pub fn for_source(source: &CollectionDescription) -> Option<&'static dyn OperationalProjection> {
    if is_clickhouse_operational_source(&source.source) && source.observation.snapshot().is_some() {
        Some(&clickhouse::LEGACY_PROJECTION)
    } else {
        None
    }
}
