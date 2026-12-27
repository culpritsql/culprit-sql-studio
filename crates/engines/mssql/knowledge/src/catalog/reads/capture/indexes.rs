use super::CatalogRecipe;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::catalog::reads::indexes;
use crate::catalog::sql::CatalogWindow;
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_model::catalog::MAX_CATALOG_EXPRESSION_BYTES;
use culprit_protocol::CollectionBudget;
pub struct Indexes;
#[async_trait::async_trait]
impl CatalogRecipe for Indexes {
    type Layout = (indexes::Layout, culprit_model::Engine);
    const READ: CatalogRead = CatalogRead::Indexes;
    async fn layout<R: SqlServerSession>(&self, reader: &mut R, budget: &CollectionBudget) -> Result<Self::Layout> {
        Ok((
            indexes::Layout {
                state: indexes::shown_state(reader).await?,
                expression_limit: MAX_CATALOG_EXPRESSION_BYTES.min(budget.max_sql_bytes as usize),
            },
            reader.engine(),
        ))
    }
    fn query(&self, (layout, _): &Self::Layout, window: CatalogWindow) -> String {
        indexes::window_sql(layout, window)
    }
    fn decode(&self, row: &NativeRow, (layout, engine): &Self::Layout) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Index(Box::new(indexes::decode_in(row, layout, engine.grammar())?.snapshot)))
    }
}
