use super::CatalogRecipe;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::catalog::reads::foreign_keys;
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
pub struct ForeignKeys;
#[async_trait::async_trait]
impl CatalogRecipe for ForeignKeys {
    type Layout = ();
    const READ: CatalogRead = CatalogRead::ForeignKeys;
    async fn layout<R: SqlServerSession>(&self, _reader: &mut R, _budget: &CollectionBudget) -> Result<()> {
        Ok(())
    }
    fn query(&self, _: &()) -> String {
        foreign_keys::select_sql()
    }
    fn decode(&self, row: &NativeRow, _: &()) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::ForeignKey(Box::new(crate::catalog::foreign_keys::MssqlForeignKey::decode(row)?)))
    }
}
