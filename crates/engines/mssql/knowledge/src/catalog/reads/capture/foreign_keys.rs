use super::{CatalogRecipe, ObjectsOf};
use crate::catalog::capture::CatalogRow;
use crate::catalog::sql::{CatalogWindow, foreign_key_window};
use crate::row::{NativeRow, RowError};
use culprit_model::GrammarProfile;
use culprit_protocol::CollectionBudget;
pub struct ForeignKeys;
impl CatalogRecipe for ForeignKeys {
    type Layout = ();
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::PARENT_TABLES);
    fn layouts(_: &CollectionBudget) -> Vec<()> {
        vec![()]
    }
    fn query(_: &(), window: CatalogWindow) -> String {
        foreign_key_window(window)
    }
    fn decode(row: &NativeRow, _: &(), _: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::ForeignKey(Box::new(crate::catalog::foreign_keys::MssqlForeignKey::decode(row)?)))
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}
