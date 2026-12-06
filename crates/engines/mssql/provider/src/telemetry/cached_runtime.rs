use super::streamed::{SnapshotAcquisition, SnapshotRecipe};
use crate::{cached_runtime, read::NativeRead, value::Rec};
use culprit_core::{Result, Source, telemetry::*};
use culprit_mssql_knowledge::dataset::MssqlDataset;
pub(super) struct CachedRuntime;
#[async_trait::async_trait]
impl SnapshotRecipe for CachedRuntime {
    type Layout = cached_runtime::Layout;
    const ACQUISITION: SnapshotAcquisition = SnapshotAcquisition::KnownReadableDatabaseCache;
    const DATASET: SnapshotDataset = SnapshotDataset::Mssql(MssqlDataset::CachedRuntime);
    const NAME: &'static str = CACHED_RUNTIME_READ_SOURCE;
    const SOURCE: &'static Source = &crate::sources::PLAN_CACHE;
    async fn layout<R: NativeRead>(&self, reader: &mut R, _budget: &CollectionBudget) -> Result<Option<Self::Layout>> {
        cached_runtime::Layout::read(reader).await.map(Some)
    }
    fn query(&self, layout: &Self::Layout) -> String {
        cached_runtime::acquisition_sql(layout)
    }
    fn decode(&self, row: &Rec, _: &Self::Layout, _source: &CollectionDescription) -> Result<TelemetryRecord> {
        let runtime = cached_runtime::decode(row)?;
        Ok(TelemetryRecord::Operational(culprit_core::Observation::sample(
            Self::SOURCE.name,
            runtime.context.identity.key()?,
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlCachedRuntime(Box::new(runtime)),
            )),
        )))
    }
    fn complete_record_scope(&self, record: &TelemetryRecord) -> bool {
        matches!(record,TelemetryRecord::Operational(culprit_core::Observation { body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::MssqlCachedRuntime(runtime))), .. }) if runtime.measured())
    }
}
