//! Bind a connected native cache read to its admitted dataset or exact retained-plan question.

use super::{EngineFact, MssqlFact};
use crate::mssql::telemetry::*;
use culprit_core::{
    Observation, ObservationBody,
    read_adapter::{PageBinding, SnapshotRecord},
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::plan_capture::cache::{CacheFocus, CacheHeader, CacheRead, CacheRow};
use culprit_protocol::SourcePartition;
pub(crate) const fn cache_dataset(read: CacheRead) -> SnapshotDataset {
    match read.native_dataset() {
        Some(native) => SnapshotDataset::Native(NativeDataset::Mssql(native)),
        None => SnapshotDataset::RetainedPlans,
    }
}
pub(crate) struct CacheBinding {
    read: CacheRead,
    focus_key: Option<String>,
}
impl CacheBinding {
    pub fn admit(request: &CollectionRequest, read: CacheRead) -> Result<(Self, Option<CacheFocus>)> {
        request.validate()?;
        request.subject.require_database()?;
        if request.selection == CollectionSelection::plain_snapshot(cache_dataset(read)) {
            return Ok((Self { read, focus_key: None }, None));
        }
        let question = read.question().map(SourceReadQuestion::Mssql).ok_or_else(culprit_mssql::row::invalid_data)?;
        let (focus, owner) = request.selection.local_read(question)?;
        let SourceReadPrerequisite::Mssql(proof) = &focus.prerequisite else {
            return Err(culprit_mssql::row::invalid_data());
        };
        let selected = proof.cache_selection().ok_or_else(culprit_mssql::row::invalid_data)?;
        Ok((Self { read, focus_key: Some(focus.key()?) }, Some(CacheFocus { selected, owner: owner.clone() })))
    }
}
impl PageBinding<BuiltinCaptureFiles, CacheHeader, CacheRow> for CacheBinding {
    fn supports_source_read(&self, question: SourceReadQuestion) -> bool {
        self.focus_key.is_some() && self.read.question().map(SourceReadQuestion::Mssql) == Some(question)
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
        let (partition, observation) = match (&self.focus_key, self.read.question()) {
            (Some(key), Some(question)) => {
                let (question, read) = (SourceReadQuestion::Mssql(question), Box::new(read.clone()));
                let observation = SourceObservation::paged_source_read(snapshot, question, key.clone(), read);
                (SourcePartition::Target, observation)
            }
            _ => (read.partition.clone(), SourceObservation::paged(snapshot)),
        };
        Ok(CollectionDescription::of_read(read.target.clone(), partition, header.read.name(), observation))
    }
    fn record(&self, row: CacheRow, header: &CacheHeader, source: &CollectionDescription) -> Result<SnapshotRecord> {
        let name = header.read.source();
        if !row.belongs_to(header.read) {
            return Err(culprit_mssql::row::invalid_data());
        }
        let (complete_scope, record) = match row {
            CacheRow::StatementGrants(row) => (
                row.is_complete_scope(),
                sample(name, row.context.identity.row_name()?.into_text(), MssqlFact::MssqlStatementGrants(row)),
            ),
            CacheRow::Runtime(row) => (
                row.is_complete_scope(),
                sample(name, row.context.identity.row_name()?.into_text(), MssqlFact::MssqlCachedRuntime(row)),
            ),
            CacheRow::Definition(read) => {
                let definition = Box::new(read.bind(source)?);
                (definition.is_complete_scope(), object(name, MssqlFact::MssqlCachedDefinition(definition))?)
            }
            // It is what the question asked for, whatever the rest of the cache has.
            CacheRow::StatementPlan(found) => (true, object(name, MssqlFact::MssqlStatementPlan(found))?),
            CacheRow::Retained(read) => {
                let definition = Box::new(read.bind(source)?);
                (definition.is_complete_scope(), object(name, MssqlFact::MssqlRetainedPlan(definition))?)
            }
        };
        Ok(SnapshotRecord { source: name.into(), record, complete_scope })
    }
}
fn sample(source: &str, key: String, fact: MssqlFact) -> TelemetryRecord {
    let body = ObservationBody::Engine(EngineFact::Mssql(fact));
    TelemetryRecord::Operational(Observation::sample(source, key, body))
}
fn object(source: &str, fact: MssqlFact) -> Result<TelemetryRecord> {
    Ok(TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
        source.into(),
        ObjectDefinitionFact::Engine(EngineFact::Mssql(fact)),
    )?))
}

pub(super) fn bind_cache_summary(
    summary: &culprit_mssql::plan_cache::summary::PlanCacheSummary,
) -> Vec<TelemetryRecord> {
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
