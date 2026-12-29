use super::CatalogRecipe;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::catalog::reads::partitions;
use crate::catalog::sql::CatalogWindow;
use crate::reads::WithoutRights;
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_protocol::CollectionBudget;
pub struct Partitions;
#[async_trait::async_trait]
impl CatalogRecipe for Partitions {
    type Layout = (usize, culprit_model::Engine);
    type Row = CatalogRow;
    const SOURCE: &'static str = CatalogRead::Partitions.source();
    const WITHOUT_RIGHTS: WithoutRights = WithoutRights::ObjectsHidden;
    const LIST: Option<CatalogRead> = Some(CatalogRead::Partitions);
    async fn layout<R: SqlServerSession>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Self::Layout> {
        Ok((MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize), reader.engine()))
    }
    fn query(&self, (maximum_bytes, _): &Self::Layout, window: CatalogWindow) -> String {
        partitions::select_sql(partitions::Selection::AllIndexes(window), *maximum_bytes)
    }
    fn decode(&self, row: &NativeRow, (maximum_bytes, engine): &Self::Layout) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Partition(Box::new(
            crate::catalog::partitions::Boundary::decode(row, *maximum_bytes, engine.grammar())?.definition,
        )))
    }
}
