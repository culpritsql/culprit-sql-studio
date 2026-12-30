use super::{CatalogRecipe, ObjectsOf};
use crate::catalog::capture::CatalogRow;
use crate::catalog::reads::tables;
use crate::catalog::sql::CatalogWindow;
use crate::row::{NativeRow, RowError};
use culprit_model::GrammarProfile;
use culprit_protocol::CollectionBudget;
pub struct Tables;
impl CatalogRecipe for Tables {
    type Layout = tables::Layout;
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::TABLES);
    fn layouts(_: &CollectionBudget) -> Vec<tables::Layout> {
        vec![tables::Layout::new(true)]
    }
    fn query(layout: &tables::Layout, window: CatalogWindow) -> String {
        tables::window_sql(layout, window)
    }
    fn decode(row: &NativeRow, layout: &tables::Layout, _: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Table(Box::new(tables::decode(row, layout)?)))
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}
