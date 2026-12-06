use super::streamed::{SnapshotAcquisition, SnapshotRecipe};
use crate::{partitions, read::NativeRead, value::Rec};
use culprit_core::{Result, Source, telemetry::*};
pub(super) struct Partitions;
#[async_trait::async_trait]
impl SnapshotRecipe for Partitions {
    type Layout = (usize, culprit_model::ResolvedEngine);
    const DATASET: SnapshotDataset = SnapshotDataset::Partitions;
    const NAME: &'static str = "partition-boundary-state";
    const SOURCE: &'static Source = &crate::sources::PARTITIONS;
    const ACQUISITION: SnapshotAcquisition = SnapshotAcquisition::DatabaseCatalog;
    const REQUIRES_FULL_METADATA: bool = true;
    async fn layout<R: NativeRead>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Option<Self::Layout>> {
        Ok(Some((MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize), reader.engine())))
    }
    fn query(&self, (maximum_bytes, _): &Self::Layout) -> String {
        partitions::select_sql(partitions::Selection::AllIndexes, *maximum_bytes)
    }
    fn decode(
        &self,
        row: &Rec,
        (maximum_bytes, engine): &Self::Layout,
        _source: &CollectionDescription,
    ) -> Result<TelemetryRecord> {
        Ok(TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
            Self::SOURCE.name.into(),
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlPartitionBoundary(Box::new(
                    culprit_mssql_knowledge::catalog::partitions::Boundary::decode(
                        row,
                        *maximum_bytes,
                        engine.grammar(),
                    )?
                    .definition,
                )),
            )),
        )?))
    }
    fn complete_record_scope(&self, record: &TelemetryRecord) -> bool {
        matches!(record,TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord {fact:ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::MssqlPartitionBoundary(boundary))),..})
            if boundary.value_identity_complete())
    }
}
