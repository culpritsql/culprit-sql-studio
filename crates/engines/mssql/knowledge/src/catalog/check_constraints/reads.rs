use crate::catalog::capture::CatalogRow;
use crate::catalog::reads::capture::{CatalogRecipe, ObjectsOf, expression_limit};
use crate::catalog::sql::{CatalogWindow, check_constraints};
use crate::row::{NativeRow, RowError};
use culprit_model::GrammarProfile;
use culprit_protocol::CollectionBudget;
pub struct CheckConstraints;
impl CatalogRecipe for CheckConstraints {
    type Layout = usize;
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::PARENT_TABLES);
    fn layouts(budget: &CollectionBudget) -> Vec<usize> {
        vec![expression_limit(budget)]
    }
    fn query(limit: &usize, window: CatalogWindow) -> String {
        check_constraints(*limit, window)
    }
    fn decode(row: &NativeRow, limit: &usize, grammar: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::CheckConstraint(Box::new(crate::catalog::check_constraints::MssqlCheckConstraint::decode(
            row, *limit, grammar,
        )?)))
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}
