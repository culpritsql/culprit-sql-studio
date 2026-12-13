use super::streamed::catalog::CatalogRecipe;
use crate::{read::NativeRead, value::Rec};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::capture::{CatalogRead, CatalogRow};
use culprit_protocol::CollectionBudget;
pub(super) struct Objects;
#[async_trait::async_trait]
impl CatalogRecipe for Objects {
    type Layout = ();
    const READ: CatalogRead = CatalogRead::Objects;
    async fn layout<R: NativeRead>(&self, _reader: &mut R, _budget: &CollectionBudget) -> Result<()> {
        Ok(())
    }
    fn query(&self, _: &()) -> String {
        culprit_mssql_knowledge::catalog::sql::objects(false)
    }
    fn decode(&self, row: &Rec, _: &()) -> Result<CatalogRow> {
        Ok(CatalogRow::Object(Box::new(culprit_mssql_knowledge::catalog::objects::MssqlCatalogObject::decode(row)?)))
    }
}
