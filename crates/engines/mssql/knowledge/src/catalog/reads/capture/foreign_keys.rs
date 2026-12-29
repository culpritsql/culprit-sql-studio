use super::CatalogRecipe;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::catalog::sql::{CatalogWindow, foreign_key_window};
use crate::reads::WithoutRights;
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
pub struct ForeignKeys;
#[async_trait::async_trait]
impl CatalogRecipe for ForeignKeys {
    type Layout = ();
    type Row = CatalogRow;
    const SOURCE: &'static str = CatalogRead::ForeignKeys.source();
    const WITHOUT_RIGHTS: WithoutRights = WithoutRights::ObjectsHidden;
    const LIST: Option<CatalogRead> = Some(CatalogRead::ForeignKeys);
    async fn layout<R: SqlServerSession>(&self, _reader: &mut R, _budget: &CollectionBudget) -> Result<()> {
        Ok(())
    }
    fn query(&self, _: &(), window: CatalogWindow) -> String {
        foreign_key_window(window)
    }
    fn decode(&self, row: &NativeRow, _: &()) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::ForeignKey(Box::new(crate::catalog::foreign_keys::MssqlForeignKey::decode(row)?)))
    }
}
