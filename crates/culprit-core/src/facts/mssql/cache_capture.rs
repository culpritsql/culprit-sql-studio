//! Bind a connected native cache read to its admitted dataset or exact retained-plan question.
use super::{bind_cached_definition, bind_retained_definition};
use crate::{
    Observation, ObservationBody, Result,
    facts::{EngineFact, MssqlFact},
    read_adapter::{BoundPagedReader, PageBinding, SnapshotRecord, SnapshotSource},
    telemetry::*,
};
use culprit_mssql::plan_capture::cache::{CacheFocus, CacheHeader, CacheRead, CacheRow};
use culprit_read::NativePagedCapture;
use std::convert::Infallible;
pub const fn cache_dataset(read: CacheRead) -> SnapshotDataset {
    match read {
        CacheRead::StatementGrants => SnapshotDataset::Mssql(MssqlDataset::StatementGrants),
        CacheRead::Runtime => SnapshotDataset::Mssql(MssqlDataset::CachedRuntime),
        CacheRead::Definitions => SnapshotDataset::Mssql(MssqlDataset::CachedDefinitions),
        CacheRead::RetainedPlans => SnapshotDataset::RetainedPlans,
    }
}
const QUESTION: SourceReadQuestion = SourceReadQuestion::Mssql(MssqlQuestion::RelationalInputContext);
pub struct CacheBinding<W> {
    read: CacheRead,
    focus_key: Option<String>,
    work: fn(W) -> ReadWorkMetrics,
}
impl<W> CacheBinding<W> {
    pub fn admit(
        request: &CollectionRequest,
        read: CacheRead,
        work: fn(W) -> ReadWorkMetrics,
    ) -> Result<(Self, Option<CacheFocus>)> {
        request.validate()?;
        request.subject.require_database()?;
        if request.selection == CollectionSelection::plain_snapshot(cache_dataset(read)) {
            return Ok((Self { read, focus_key: None, work }, None));
        }
        let CollectionSelection::SourceRead { focus, execution } = &request.selection else {
            return Err(culprit_mssql::row::invalid_data());
        };
        if read != CacheRead::RetainedPlans || focus.question != QUESTION {
            return Err(culprit_mssql::row::invalid_data());
        }
        let SourceReadPrerequisite::Mssql(MssqlPrerequisite::ObservedCurrentRequestPlan { context, .. }) =
            &focus.prerequisite
        else {
            return Err(culprit_mssql::row::invalid_data());
        };
        let SourceReadExecutionScope::Local(owner) = execution.as_ref() else {
            return Err(culprit_mssql::row::invalid_data());
        };
        let selection = CacheFocus { statement: context.as_ref().clone(), owner: owner.clone() };
        Ok((Self { read, focus_key: Some(focus.key()?), work }, Some(selection)))
    }
    pub fn bind<R>(self, native: R, request: &CollectionRequest) -> Result<SnapshotSource<BoundPagedReader<R, Self>>>
    where
        R: NativePagedCapture<Header = CacheHeader, Row = CacheRow, Settings = Infallible, Work = W>,
        W: Send,
    {
        SnapshotSource::new(BoundPagedReader::new(native, self), request)
    }
}
impl<R, W: Send> PageBinding<R> for CacheBinding<W>
where
    R: NativePagedCapture<Header = CacheHeader, Row = CacheRow, Settings = Infallible, Work = W>,
{
    fn supports_source_read(&self, question: SourceReadQuestion) -> bool {
        self.read == CacheRead::RetainedPlans && self.focus_key.is_some() && question == QUESTION
    }
    fn description(&self, header: &CacheHeader) -> Result<CollectionDescription> {
        if self.read != header.read {
            return Err(CollectionStop::SourceChanged.error());
        }
        let read = &header.context;
        let snapshot = PagedSnapshotDescription {
            dataset: cache_dataset(header.read),
            observed_from: read.observed_from.clone(),
            sources: vec![header.read.source().into()],
        };
        let (partition, observation) = match &self.focus_key {
            Some(key) => (
                SourcePartition::Target,
                SourceObservation::paged_source_read(snapshot, QUESTION, key.clone(), Box::new(read.clone())),
            ),
            None => (read.partition.clone(), SourceObservation::paged(snapshot)),
        };
        Ok(CollectionDescription {
            target: read.target.clone(),
            partition,
            observation,
            source: header.read.name().into(),
            continuity: SourceContinuity::Unverified,
        })
    }
    fn record(&self, row: &CacheRow, header: &CacheHeader, source: &CollectionDescription) -> Result<SnapshotRecord> {
        let name = header.read.source();
        let (record, complete_scope) = match (header.read, row) {
            (CacheRead::StatementGrants, CacheRow::StatementGrants(row)) => {
                let record = TelemetryRecord::Operational(Observation::sample(
                    name,
                    row.context.identity.key()?,
                    ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlStatementGrants(row.clone()))),
                ));
                (record, row.context.identity.has_plan_handle())
            }
            (CacheRead::Runtime, CacheRow::Runtime(row)) => {
                let record = TelemetryRecord::Operational(Observation::sample(
                    name,
                    row.context.identity.key()?,
                    ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCachedRuntime(row.clone()))),
                ));
                (record, row.measured())
            }
            (CacheRead::Definitions, CacheRow::Definition(read)) => {
                let definition = bind_cached_definition(read.as_ref().clone(), Some(source))?;
                let complete = definition.context.identity.has_plan_handle()
                    && !matches!(
                        definition.estimated_plan.payload,
                        DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
                    );
                (object(name, MssqlFact::MssqlCachedDefinition(Box::new(definition)))?, complete)
            }
            (CacheRead::RetainedPlans, CacheRow::Retained(read)) => {
                let definition = bind_retained_definition(read.as_ref().clone(), Some(source))?;
                let complete = definition.context.identity.has_plan_handle()
                    && !matches!(
                        definition.batch_plan.payload,
                        DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
                    );
                (object(name, MssqlFact::MssqlRetainedPlan(Box::new(definition)))?, complete)
            }
            _ => return Err(culprit_mssql::row::invalid_data()),
        };
        Ok(SnapshotRecord { source: name.into(), record, complete_scope })
    }
    fn settings(&self, value: Infallible) -> Result<NativeSettingsContext> {
        match value {}
    }
    fn work(&self, work: W) -> ReadWorkMetrics {
        (self.work)(work)
    }
}
fn object(source: &str, fact: MssqlFact) -> Result<TelemetryRecord> {
    Ok(TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
        source.into(),
        ObjectDefinitionFact::Engine(EngineFact::Mssql(fact)),
    )?))
}

pub fn bind_cache_summary(summary: &culprit_mssql::plan_cache::summary::PlanCacheSummary) -> Vec<TelemetryRecord> {
    let source = culprit_mssql::read_sources::query_store::PLAN_CACHE_USE.id;
    summary
        .counters()
        .map(|sample| {
            TelemetryRecord::Operational(Observation::sample(
                source,
                sample.key.clone(),
                ObservationBody::CounterSample(sample),
            ))
        })
        .into()
}
