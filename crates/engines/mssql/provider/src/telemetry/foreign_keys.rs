use super::streamed::catalog::CatalogRecipe;
use crate::{foreign_keys, read::NativeRead, value::Rec};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::capture::{CatalogRead, CatalogRow};
use culprit_protocol::CollectionBudget;
pub(super) struct ForeignKeys;
#[async_trait::async_trait]
impl CatalogRecipe for ForeignKeys {
    type Layout = ();
    const READ: CatalogRead = CatalogRead::ForeignKeys;
    async fn layout<R: NativeRead>(&self, _reader: &mut R, _budget: &CollectionBudget) -> Result<()> {
        Ok(())
    }
    fn query(&self, _: &()) -> String {
        foreign_keys::select_sql()
    }
    fn decode(&self, row: &Rec, _: &()) -> Result<CatalogRow> {
        Ok(CatalogRow::ForeignKey(Box::new(culprit_mssql_knowledge::catalog::foreign_keys::MssqlForeignKey::decode(
            row,
        )?)))
    }
}
