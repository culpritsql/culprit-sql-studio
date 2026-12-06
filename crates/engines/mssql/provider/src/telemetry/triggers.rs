use super::streamed::catalog::CatalogRecipe;
use crate::{read::NativeRead, triggers, value::Rec};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::capture::{CatalogRead, CatalogRow};
use culprit_protocol::CollectionBudget;
pub(super) struct Triggers;
#[async_trait::async_trait]
impl CatalogRecipe for Triggers {
    type Layout = ();
    const READ: CatalogRead = CatalogRead::Triggers;
    async fn layout<R: NativeRead>(&self, _: &mut R, _: &CollectionBudget) -> Result<()> {
        Ok(())
    }
    fn query(&self, _: &()) -> String {
        triggers::select_sql(triggers::Selection::AllDml)
    }
    fn decode(&self, row: &Rec, _: &()) -> Result<CatalogRow> {
        Ok(CatalogRow::Trigger(Box::new(culprit_mssql_knowledge::catalog::triggers::MssqlDmlTrigger::decode(row)?)))
    }
}
