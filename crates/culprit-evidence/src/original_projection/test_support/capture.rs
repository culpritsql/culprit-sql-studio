//! Original rows with real export receipts. There is no warehouse or installed engine involved.
use super::{Dataset, NoNativeDataset, context, history};
use crate::original_projection::{
    OriginalProjection, OriginalProjectionRecord,
    catalog::{CatalogRow, CatalogScope, CatalogSource, ReadOwner},
    invalid,
    state::SnapshotEnvelope,
    statements::StatementRecord,
};
use culprit_model::{
    CaptureIdentity, Engine, EngineId, Error, NativeQueryIdentity, Result, SourceContinuity, StateSourceCoverage,
    plan::{DefinitionPayload, digest},
    workload::StatementOrigin,
};
use culprit_protocol::{
    CaptureExport, CollectionTarget, DiagnosticCaptureRef, EXPORT_FORMAT_VERSION, ExportedRecord, NativeReadContext,
    NativeRecordIdentity, QueryHistoryDescription, REPRESENTATION_VERSION, ReferenceCoverage, ReplayOrigin,
    ReplaySource, RetainedRecord, SnapshotStreams, SourcePartition, StateSnapshotDescription, StatementCounterRead,
    TelemetryStream, batch_id,
    captured_snapshot::{
        CapturedSource, CapturedStreamRows,
        history::{HistoryScope, HistorySource},
    },
    query_definitions::{DefinitionSource, NativeDefinitionIdentity, NativeRetainedPlan, QueryDefinition},
    source_observation::CollectionSource,
    synthesis_catalog::SavedObject,
};
use serde::{Deserialize, Serialize};

mod domain;
pub(crate) use domain::Domain;

pub(crate) const VIEW: &str = "statements";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
enum Observation {
    Snapshot(StateSnapshotDescription<Dataset>),
    History(Box<QueryHistoryDescription>),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub(crate) struct Source {
    pub context: NativeReadContext,
    observation: Observation,
}

impl Source {
    fn streams(&self) -> &'static [TelemetryStream] {
        match &self.observation {
            Observation::Snapshot(header) => header.dataset.snapshot_streams(),
            Observation::History(_) => &[TelemetryStream::QueryDefinitions, TelemetryStream::PlanDefinitions],
        }
    }

    fn scope_id(&self) -> String {
        digest(&serde_json::to_vec(self).unwrap())
    }
}

impl SnapshotEnvelope for Source {
    type Dataset = Dataset;
    fn target(&self) -> &CollectionTarget {
        &self.context.target
    }
    fn snapshot(&self) -> Option<&StateSnapshotDescription<Dataset>> {
        match &self.observation {
            Observation::Snapshot(header) => Some(header),
            Observation::History(_) => None,
        }
    }
}

impl CatalogSource for Source {
    type NativeDataset = NoNativeDataset;
    fn catalog_scope(&self) -> Option<CatalogScope<'_>> {
        let owner = match &self.observation {
            Observation::Snapshot(_) => ReadOwner::CatalogAcquisition(&self.context),
            Observation::History(_) => ReadOwner::HistoryAcquisition(&self.context),
        };
        Some(CatalogScope { name: VIEW, partition: &self.context.partition, owner: Some(owner) })
    }
}

impl CapturedSource for Source {
    type Record = Row;
    fn selected_streams(&self) -> Result<&[TelemetryStream]> {
        Ok(self.streams())
    }
    fn snapshot_population(&self) -> Result<CapturedStreamRows> {
        let header = self.snapshot().ok_or_else(invalid)?;
        Ok(CapturedStreamRows { stream: self.streams()[0], rows: header.records })
    }
}

impl HistorySource for Source {
    fn history_scope(&self) -> Option<HistoryScope<'_>> {
        let Observation::History(history) = &self.observation else { return None };
        Some(HistoryScope { target: self.target(), partition: &self.context.partition, history })
    }
}

impl CollectionSource for Source {
    type Observation = NativeReadContext;
    fn observation(&self) -> &Self::Observation {
        &self.context
    }
    fn source_name(&self) -> &str {
        VIEW
    }
    fn continuity(&self) -> &SourceContinuity {
        &SourceContinuity::Unverified
    }
    fn target_partition(&self) -> (&CollectionTarget, &SourcePartition) {
        (self.target(), &self.context.partition)
    }
    fn partition_is_consistent(&self) -> bool {
        self.context.partition.is_qualified()
    }
}

impl DefinitionSource for Source {
    fn scoped_definition(&self, domain: &'static str, identity: &impl Serialize) -> Result<String> {
        Ok(digest(&serde_json::to_vec(&(domain, self.target(), identity)).unwrap()))
    }
}

impl ReplaySource for Source {
    fn replay_origin(&self) -> Option<ReplayOrigin<'_>> {
        Some(match self.snapshot() {
            Some(header) => ReplayOrigin::Catalog { observed_until: &header.observed_until },
            None => ReplayOrigin::Observation,
        })
    }

    fn server_time(&self) -> Option<(&str, &str)> {
        Some((&self.context.observed_from, &self.context.observed_until))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub(crate) struct Row {
    identity: NativeRecordIdentity,
    definition: Option<QueryDefinition>,
}

impl CaptureExport for Row {
    type Source = Source;

    fn export(source: &Source, capture: &CaptureIdentity, record: Self) -> Result<ExportedRecord<Self>> {
        record.validate_retained(source)?;
        let key = digest(&serde_json::to_vec(&(&source.scope_id(), &record)).unwrap());
        Ok(ExportedRecord {
            format_version: EXPORT_FORMAT_VERSION,
            representation_version: REPRESENTATION_VERSION,
            capture: capture.clone(),
            batch_id: batch_id(&capture.observation_id, record.stream())?,
            record_id: Some(key.into()),
            record,
        })
    }
    fn export_in(
        source: &Source,
        capture: &CaptureIdentity,
        record: Self,
        owner: Engine,
    ) -> Result<ExportedRecord<Self>> {
        if owner.id() != source.target().engine() {
            return Err(invalid());
        }
        Self::export(source, capture, record)
    }
}

impl RetainedRecord for Row {
    fn receipt_scope_id(source: &Source) -> Result<String> {
        Ok(source.scope_id())
    }
    fn declared_population(source: &Source) -> Option<CapturedStreamRows> {
        source.snapshot_population().ok()
    }
    fn source_owner(source: &Source) -> EngineId {
        source.target().engine()
    }
    fn stream(&self) -> TelemetryStream {
        self.identity.stream()
    }
    fn native_identity(&self) -> NativeRecordIdentity {
        self.identity.clone()
    }
    fn is_valid(&self) -> bool {
        self.identity.is_valid()
    }
    fn measurement_references_resolved(&self) -> Option<bool> {
        None
    }
    fn validate_retained(&self, source: &Source) -> Result<()> {
        (self.is_valid() && source.streams().contains(&self.stream())).then_some(()).ok_or_else(invalid)
    }
}

impl CatalogRow for Row {
    fn saved_object(&self) -> Option<SavedObject<'_>> {
        let key = &self.definition.as_ref()?.identity;
        Some(SavedObject { id: &key.query_id, qualifiers: &key.qualifiers, properties: None })
    }
}

impl StatementRecord for Row {
    fn statement_read<'a>(
        _: &'a Source,
        _: &[OriginalProjectionRecord<'a, ExportedRecord<Self>>],
        _: bool,
    ) -> Result<StatementCounterRead<'a>> {
        Err(invalid())
    }
    fn statement_definition(&self) -> Option<&QueryDefinition> {
        self.definition.as_ref()
    }
    fn retained_plan(&self) -> Option<&NativeRetainedPlan> {
        None
    }
}

impl<'a> TryFrom<&'a Row> for &'a QueryDefinition {
    type Error = Error;
    fn try_from(row: &'a Row) -> Result<Self> {
        row.definition.as_ref().ok_or_else(invalid)
    }
}

pub(crate) struct Capture {
    pub source: Source,
    rows: Vec<ExportedRecord<Row>>,
    coverage: ReferenceCoverage,
}

impl Capture {
    pub fn snapshot(dataset: Dataset, hour: u32) -> Self {
        let owner = context(hour, hour + 1);
        let header = StateSnapshotDescription {
            dataset,
            observed_from: owner.observed_from.clone(),
            observed_until: owner.observed_until.clone(),
            records: 0,
            sources: vec![StateSourceCoverage::collected(VIEW.into(), 0)],
        };
        let source = Source { context: owner, observation: Observation::Snapshot(header) };
        Self { source, rows: vec![], coverage: ReferenceCoverage::default() }
    }
    pub fn history(hour: u32) -> Self {
        let mut owner = context(hour, hour + 1);
        owner.partition = SourcePartition::Target;
        let source = Source { context: owner, observation: Observation::History(Box::new(history(hour))) };
        Self { source, rows: vec![], coverage: ReferenceCoverage::default() }
    }
    /// A history whose statements ran until this time.
    pub fn ran_until(mut self, until: &str) -> Self {
        let Observation::History(history) = &mut self.source.observation else { panic!("expected a history") };
        history.interval.from = "2026-10-01T03:00:00Z".into();
        history.interval.until = until.into();
        self
    }
    pub fn header(&mut self) -> &mut StateSnapshotDescription<Dataset> {
        let Observation::Snapshot(header) = &mut self.source.observation else { panic!("expected a snapshot") };
        header
    }
    fn receipt(&self) -> DiagnosticCaptureRef {
        let key = self.source.scope_id();
        DiagnosticCaptureRef {
            capture: crate::original_projection::tests::receipt(&key, &key, "1", "1").capture,
            source_scope_id: key.clone(),
            manifest_sha256: digest(key.as_bytes()).into(),
        }
    }
    pub fn definitions(mut self, names: &[&str]) -> Self {
        if let Observation::Snapshot(header) = &mut self.source.observation {
            header.records = names.len() as u32;
            header.sources = vec![StateSourceCoverage::collected(VIEW.into(), header.records)];
        }
        let capture = self.receipt().capture;
        for &name in names {
            let identity = NativeQueryIdentity { query_id: name.into(), qualifiers: Default::default() };
            let id = identity.definition_id(&self.source).unwrap();
            let definition = QueryDefinition {
                id: id.clone(),
                origin: StatementOrigin::Application,
                monitoring_template_id: None,
                identity,
                variant_family: None,
                context: Default::default(),
                context_available: true,
                source_text_bytes: None,
                sql: DefinitionPayload::from_redacted_text("select amount from orders".into()),
            };
            let native = match self.source.snapshot() {
                Some(_) => NativeRecordIdentity::ObjectDefinition { source: VIEW.into(), key: id },
                None => NativeRecordIdentity::QueryDefinition(id),
            };
            let row = Row { identity: native, definition: Some(definition) };
            self.rows.push(Row::export(&self.source, &capture, row).unwrap());
        }
        self
    }
    /// Export a correctly sealed row whose definition no longer names the original query.
    pub fn change_definition(&mut self, edit: impl FnOnce(&mut QueryDefinition)) {
        let mut record = self.rows[0].record.clone();
        edit(record.definition.as_mut().unwrap());
        self.rows[0] = Row::export(&self.source, &self.receipt().capture, record).unwrap();
    }
    pub fn with_plan(mut self) -> Self {
        let identity = NativeRecordIdentity::PlanDefinition(digest(b"plan"));
        let row = Row { identity, definition: None };
        self.rows.push(Row::export(&self.source, &self.receipt().capture, row).unwrap());
        self
    }
    pub fn original(&self) -> OriginalProjection<'_, Row> {
        let mut counts = self.source.streams().iter().map(|stream| (*stream, 0)).collect::<Vec<_>>();
        let mut rows = vec![];
        for row in &self.rows {
            let stream = row.record.stream();
            let (_, count) = counts.iter_mut().find(|(kind, _)| *kind == stream).unwrap();
            rows.push(OriginalProjectionRecord::new(row, *count, row.payload_sha256().unwrap()));
            *count += 1;
        }
        OriginalProjection {
            source: &self.source,
            receipt: self.receipt(),
            rows,
            coverage: &self.coverage,
            streams: counts,
            collected_from: &self.source.context.observed_from,
            collected_until: &self.source.context.observed_until,
            gaps: &[],
        }
    }
}
