use super::{CatalogRecipe, ObjectsOf};
use crate::catalog::capture::CatalogRow;
use crate::catalog::reads::triggers;
use crate::catalog::sql::CatalogWindow;
use crate::row::{NativeRow, RowError};
use culprit_model::GrammarProfile;
use culprit_protocol::CollectionBudget;
pub struct Triggers;
impl CatalogRecipe for Triggers {
    type Layout = ();
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::PARENT_TABLES_AND_VIEWS);
    fn layouts(_: &CollectionBudget) -> Vec<()> {
        vec![()]
    }
    fn query(_: &(), window: CatalogWindow) -> String {
        triggers::select_sql(triggers::Selection::AllDml(window))
    }
    fn decode(row: &NativeRow, _: &(), _: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Trigger(Box::new(crate::catalog::triggers::MssqlDmlTrigger::decode(row)?)))
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}
