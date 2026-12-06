use super::streamed::{SnapshotAcquisition, SnapshotRecipe};
use crate::{check_constraints, read::NativeRead, value::Rec};
use culprit_core::{Result, Source, telemetry::*};
pub(super) struct CheckConstraints;
#[async_trait::async_trait]
impl SnapshotRecipe for CheckConstraints {
    type Layout = (usize, culprit_model::ResolvedEngine);
    const DATASET: SnapshotDataset = SnapshotDataset::CheckConstraints;
    const NAME: &'static str = "check-constraint-state";
    const SOURCE: &'static Source = &crate::sources::CHECK_CONSTRAINTS;
    const ACQUISITION: SnapshotAcquisition = SnapshotAcquisition::DatabaseCatalog;
    const REQUIRES_FULL_METADATA: bool = true;
    async fn layout<R: NativeRead>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Option<Self::Layout>> {
        Ok(Some((MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize), reader.engine())))
    }
    fn query(&self, (limit, _): &Self::Layout) -> String {
        check_constraints::select_sql(*limit)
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
                culprit_core::facts::MssqlFact::MssqlCheckConstraint(Box::new(
                    culprit_mssql_knowledge::catalog::check_constraints::MssqlCheckConstraint::decode(
                        row,
                        *limit,
                        engine.grammar(),
                    )?,
                )),
            )),
        )?))
    }
}
