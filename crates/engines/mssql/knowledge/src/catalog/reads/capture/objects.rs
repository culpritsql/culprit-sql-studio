use super::CatalogRecipe;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::catalog::sql::{CatalogWindow, ObjectSelection, objects};
use crate::reads::WithoutRights;
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
pub struct Objects;
#[async_trait::async_trait]
impl CatalogRecipe for Objects {
    type Layout = ();
    type Row = CatalogRow;
    const SOURCE: &'static str = CatalogRead::Objects.source();
    const WITHOUT_RIGHTS: WithoutRights = WithoutRights::ObjectsHidden;
    const LIST: Option<CatalogRead> = Some(CatalogRead::Objects);
    async fn layout<R: SqlServerSession>(&self, _reader: &mut R, _budget: &CollectionBudget) -> Result<()> {
        Ok(())
    }
    fn query(&self, _: &(), window: CatalogWindow) -> String {
        objects(ObjectSelection::All(window))
    }
    fn decode(&self, row: &NativeRow, _: &()) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Object(Box::new(crate::catalog::objects::MssqlCatalogObject::decode(row)?)))
    }
}
