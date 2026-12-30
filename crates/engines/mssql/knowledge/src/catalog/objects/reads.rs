use crate::catalog::capture::CatalogRow;
use crate::catalog::reads::capture::{CatalogRecipe, ObjectsOf};
use crate::catalog::sql::{CatalogWindow, ObjectSelection, objects};
use crate::row::{NativeRow, RowError};
use culprit_model::GrammarProfile;
use culprit_protocol::CollectionBudget;
pub struct Objects;
impl CatalogRecipe for Objects {
    type Layout = ();
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::EVERY_TYPE);
    fn layouts(_: &CollectionBudget) -> Vec<()> {
        vec![()]
    }
    fn query(_: &(), window: CatalogWindow) -> String {
        objects(ObjectSelection::All(window))
    }
    fn decode(row: &NativeRow, _: &(), _: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Object(Box::new(crate::catalog::objects::MssqlCatalogObject::decode(row)?)))
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}
