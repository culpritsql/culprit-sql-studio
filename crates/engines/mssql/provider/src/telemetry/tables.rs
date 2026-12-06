use super::streamed::catalog::CatalogRecipe;
use crate::{read::NativeRead, tables, value::Rec};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::capture::{CatalogRead, CatalogRow};
use culprit_protocol::CollectionBudget;
pub(super) struct Tables;
#[async_trait::async_trait]
impl CatalogRecipe for Tables {
    type Layout = tables::Layout;
    const READ: CatalogRead = CatalogRead::Tables;
    async fn layout<R: NativeRead>(&self, _reader: &mut R, _budget: &CollectionBudget) -> Result<Self::Layout> {
        Ok(tables::Layout::new(true))
    }
    fn query(&self, layout: &Self::Layout) -> String {
        tables::select_sql(layout)
    }
    fn decode(&self, row: &Rec, layout: &Self::Layout) -> Result<CatalogRow> {
        Ok(CatalogRow::Table(Box::new(tables::decode(row, layout)?)))
    }
}
