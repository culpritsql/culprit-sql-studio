use super::{CatalogRecipe, ObjectsOf, expression_limit};
use crate::catalog::capture::CatalogRow;
use crate::catalog::reads::partitions;
use crate::catalog::sql::CatalogWindow;
use crate::row::{NativeRow, RowError};
use culprit_model::GrammarProfile;
use culprit_protocol::CollectionBudget;
pub struct Partitions;
impl CatalogRecipe for Partitions {
    type Layout = usize;
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::TABLES);
    fn layouts(budget: &CollectionBudget) -> Vec<usize> {
        vec![expression_limit(budget)]
    }
    fn query(maximum_bytes: &usize, window: CatalogWindow) -> String {
        partitions::select_sql(partitions::Selection::AllIndexes(window), *maximum_bytes)
    }
    fn decode(row: &NativeRow, maximum_bytes: &usize, grammar: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Partition(Box::new(
            crate::catalog::partitions::Boundary::decode(row, *maximum_bytes, grammar)?.definition,
        )))
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}
