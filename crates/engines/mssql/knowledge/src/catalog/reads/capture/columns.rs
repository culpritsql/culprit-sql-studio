use super::{CatalogRecipe, ObjectsOf, expression_limit};
use crate::catalog::capture::CatalogRow;
use crate::catalog::sql::{CatalogWindow, column_window};
use crate::row::{NativeRow, RowError};
use culprit_model::GrammarProfile;
use culprit_protocol::CollectionBudget;
pub struct Columns;
impl CatalogRecipe for Columns {
    type Layout = usize;
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::TABLES);
    fn layouts(budget: &CollectionBudget) -> Vec<usize> {
        vec![expression_limit(budget)]
    }
    fn query(limit: &usize, window: CatalogWindow) -> String {
        column_window(*limit, window)
    }
    fn decode(row: &NativeRow, limit: &usize, grammar: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Column(Box::new(
            crate::catalog::columns::NativeColumn::decode(row, *limit, grammar)?.definition,
        )))
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}
