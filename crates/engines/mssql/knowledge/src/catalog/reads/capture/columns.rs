use super::CatalogRecipe;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::catalog::reads::columns;
use crate::row::NativeRow;
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_protocol::CollectionBudget;
pub struct Columns;
#[async_trait::async_trait]
impl CatalogRecipe for Columns {
    type Layout = (usize, culprit_model::ResolvedEngine);
    const READ: CatalogRead = CatalogRead::Columns;
    async fn layout<R: SqlServerSession>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Self::Layout> {
        Ok((MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize), reader.engine()))
    }
    fn query(&self, (limit, _): &Self::Layout) -> String {
        columns::select_sql(*limit)
    }
    fn decode(&self, row: &NativeRow, (limit, engine): &Self::Layout) -> Result<CatalogRow> {
        Ok(CatalogRow::Column(Box::new(
            crate::catalog::columns::NativeColumn::decode(row, *limit, engine.grammar())?.definition,
        )))
    }
}
