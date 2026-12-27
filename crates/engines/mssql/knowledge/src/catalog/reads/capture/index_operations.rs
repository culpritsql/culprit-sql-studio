use super::CatalogRecipe;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::catalog::reads::index_operations::{Layout, decode, select_sql};
use crate::catalog::sql::CatalogWindow;
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
pub struct IndexOperations;
#[async_trait::async_trait]
impl CatalogRecipe for IndexOperations {
    type Layout = Layout;
    const READ: CatalogRead = CatalogRead::IndexOperations;
    async fn layout<R: SqlServerSession>(&self, reader: &mut R, _budget: &CollectionBudget) -> Result<Layout> {
        Layout::read(reader).await
    }
    /// The server doesn't sort them, so they are always about all objects.
    fn query(&self, layout: &Layout, _: CatalogWindow) -> String {
        select_sql(layout)
    }
    fn decode(&self, row: &NativeRow, layout: &Layout) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::IndexOperations(Box::new(decode(row, layout)?)))
    }
}
