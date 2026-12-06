use super::streamed::{SnapshotAcquisition, SnapshotRecipe};
use crate::{columns, read::NativeRead, value::Rec};
use culprit_core::{Result, Source, telemetry::*};
pub(super) struct Columns;
#[async_trait::async_trait]
impl SnapshotRecipe for Columns {
    type Layout = (usize, culprit_model::ResolvedEngine);
    const DATASET: SnapshotDataset = SnapshotDataset::Columns;
    const NAME: &'static str = "column-state";
    const SOURCE: &'static Source = &crate::sources::COLUMNS;
    const ACQUISITION: SnapshotAcquisition = SnapshotAcquisition::DatabaseCatalog;
    const REQUIRES_FULL_METADATA: bool = true;
    async fn layout<R: NativeRead>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Option<Self::Layout>> {
        Ok(Some((MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize), reader.engine())))
    }
    fn query(&self, (limit, _): &Self::Layout) -> String {
        columns::select_sql(*limit)
    }
    fn decode(
        &self,
        row: &Rec,
        (limit, engine): &Self::Layout,
        _source: &CollectionDescription,
    ) -> Result<TelemetryRecord> {
        Ok(TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(
            Self::SOURCE.name.into(),
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlColumn(Box::new(
                    culprit_mssql_knowledge::catalog::columns::NativeColumn::decode(row, *limit, engine.grammar())?
                        .definition,
                )),
            )),
        )?))
    }
}
