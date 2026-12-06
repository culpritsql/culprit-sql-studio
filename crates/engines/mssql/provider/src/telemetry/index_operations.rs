use super::streamed::catalog::CatalogRecipe;
use crate::{
    index_operations::{Layout, decode, select_sql},
    read::NativeRead,
    value::Rec,
};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::capture::{CatalogRead, CatalogRow};
use culprit_protocol::CollectionBudget;
pub(super) struct IndexOperations;
#[async_trait::async_trait]
impl CatalogRecipe for IndexOperations {
    type Layout = Layout;
    const READ: CatalogRead = CatalogRead::IndexOperations;
    async fn layout<R: NativeRead>(&self, reader: &mut R, _budget: &CollectionBudget) -> Result<Layout> {
        Layout::read(reader).await
    }
    fn query(&self, layout: &Layout) -> String {
        select_sql(layout)
    }
    fn decode(&self, row: &Rec, layout: &Layout) -> Result<CatalogRow> {
        Ok(CatalogRow::IndexOperations(Box::new(decode(row, layout)?)))
    }
}
