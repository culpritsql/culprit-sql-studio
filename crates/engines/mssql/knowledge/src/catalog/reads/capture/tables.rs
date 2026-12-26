use super::CatalogRecipe;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::catalog::reads::tables;
use crate::catalog::sql::CatalogWindow;
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
pub struct Tables;
#[async_trait::async_trait]
impl CatalogRecipe for Tables {
    type Layout = tables::Layout;
    const READ: CatalogRead = CatalogRead::Tables;
    async fn layout<R: SqlServerSession>(&self, _reader: &mut R, _budget: &CollectionBudget) -> Result<Self::Layout> {
        Ok(tables::Layout::new(true))
    }
    fn query(&self, layout: &Self::Layout, window: CatalogWindow) -> String {
        tables::window_sql(layout, window)
    }
    fn decode(&self, row: &NativeRow, layout: &Self::Layout) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Table(Box::new(tables::decode(row, layout)?)))
    }
}
