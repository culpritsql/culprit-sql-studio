use super::streamed::catalog::CatalogRecipe;
use crate::{partitions, read::NativeRead, value::Rec};
use culprit_model::Result;
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_mssql_knowledge::catalog::capture::{CatalogRead, CatalogRow};
use culprit_protocol::CollectionBudget;
pub(super) struct Partitions;
#[async_trait::async_trait]
impl CatalogRecipe for Partitions {
    type Layout = (usize, culprit_model::ResolvedEngine);
    const READ: CatalogRead = CatalogRead::Partitions;
    async fn layout<R: NativeRead>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Self::Layout> {
        Ok((MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize), reader.engine()))
    }
    fn query(&self, (maximum_bytes, _): &Self::Layout) -> String {
        partitions::select_sql(partitions::Selection::AllIndexes, *maximum_bytes)
    }
    fn decode(&self, row: &Rec, (maximum_bytes, engine): &Self::Layout) -> Result<CatalogRow> {
        Ok(CatalogRow::Partition(Box::new(
            culprit_mssql_knowledge::catalog::partitions::Boundary::decode(row, *maximum_bytes, engine.grammar())?
                .definition,
        )))
    }
}
