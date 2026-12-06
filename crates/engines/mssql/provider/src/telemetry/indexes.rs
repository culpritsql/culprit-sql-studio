use super::streamed::{SnapshotAcquisition, SnapshotRecipe};
use crate::{indexes, read::NativeRead, value::Rec};
use culprit_core::{Result, Source, telemetry::*};
pub(super) struct Indexes;
#[async_trait::async_trait]
impl SnapshotRecipe for Indexes {
    type Layout = (indexes::Layout, culprit_model::ResolvedEngine);
    const DATASET: SnapshotDataset = SnapshotDataset::Indexes;
    const NAME: &'static str = "index-state";
    const SOURCE: &'static Source = &crate::sources::INDEXES;
    const ACQUISITION: SnapshotAcquisition = SnapshotAcquisition::DatabaseCatalog;
    const REQUIRES_FULL_METADATA: bool = true;
    async fn layout<R: NativeRead>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Option<Self::Layout>> {
        Ok(Some((
            indexes::Layout {
                with_dmvs: true,
                expression_limit: MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize),
            },
            reader.engine(),
        )))
    }
    fn query(&self, (layout, _): &Self::Layout) -> String {
        indexes::select_sql(layout)
    }
    fn decode(
        &self,
        row: &Rec,
        (layout, engine): &Self::Layout,
        _source: &CollectionDescription,
    ) -> Result<TelemetryRecord> {
        let index = indexes::decode_in(row, layout, engine.grammar())?.snapshot;
        Ok(TelemetryRecord::Operational(culprit_core::Observation::sample(
            Self::SOURCE.name,
            index.key()?,
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlIndex(Box::new(index)),
            )),
        )))
    }
    fn complete_record_scope(&self, record: &TelemetryRecord) -> bool {
        matches!(record,TelemetryRecord::Operational(culprit_core::Observation { body:culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::MssqlIndex(value))), .. })
            if value.configuration.as_ref().is_none_or(|configuration| configuration.partitions_complete))
    }
}
