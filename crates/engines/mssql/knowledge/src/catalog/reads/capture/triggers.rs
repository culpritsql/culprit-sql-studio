use super::CatalogRecipe;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::catalog::reads::triggers;
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
pub struct Triggers;
#[async_trait::async_trait]
impl CatalogRecipe for Triggers {
    type Layout = ();
    const READ: CatalogRead = CatalogRead::Triggers;
    async fn layout<R: SqlServerSession>(&self, _: &mut R, _: &CollectionBudget) -> Result<()> {
        Ok(())
    }
    fn query(&self, _: &()) -> String {
        triggers::select_sql(triggers::Selection::AllDml)
    }
    fn decode(&self, row: &NativeRow, _: &()) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Trigger(Box::new(crate::catalog::triggers::MssqlDmlTrigger::decode(row)?)))
    }
}
