use super::streamed::catalog::CatalogRecipe;
use crate::{columns, read::NativeRead, value::Rec};
use culprit_model::Result;
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_mssql_knowledge::catalog::capture::{CatalogRead, CatalogRow};
use culprit_protocol::CollectionBudget;
pub(super) struct Columns;
#[async_trait::async_trait]
impl CatalogRecipe for Columns {
    type Layout = (usize, culprit_model::ResolvedEngine);
    const READ: CatalogRead = CatalogRead::Columns;
    async fn layout<R: NativeRead>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Self::Layout> {
        Ok((MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize), reader.engine()))
    }
    fn query(&self, (limit, _): &Self::Layout) -> String {
        columns::select_sql(*limit)
    }
    fn decode(&self, row: &Rec, (limit, engine): &Self::Layout) -> Result<CatalogRow> {
        Ok(CatalogRow::Column(Box::new(
            culprit_mssql_knowledge::catalog::columns::NativeColumn::decode(row, *limit, engine.grammar())?.definition,
        )))
    }
}
