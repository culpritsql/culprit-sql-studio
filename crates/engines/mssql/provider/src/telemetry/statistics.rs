use super::streamed::catalog::CatalogRecipe;
use crate::{read::NativeRead, statistics, value::Rec};
use culprit_model::Result;
use culprit_mssql_knowledge::catalog::capture::{CatalogRead, CatalogRow};
use culprit_protocol::CollectionBudget;
pub(super) struct Statistics;
#[async_trait::async_trait]
impl CatalogRecipe for Statistics {
    type Layout = ();
    const READ: CatalogRead = CatalogRead::Statistics;
    async fn layout<R: NativeRead>(&self, _reader: &mut R, _budget: &CollectionBudget) -> Result<()> {
        Ok(())
    }
    fn query(&self, _: &()) -> String {
        statistics::select_sql()
    }
    fn decode(&self, row: &Rec, _: &()) -> Result<CatalogRow> {
        Ok(CatalogRow::Statistics(Box::new(
            culprit_mssql_knowledge::catalog::statistics::MssqlStatisticsSnapshot::decode(row)?,
        )))
    }
}
