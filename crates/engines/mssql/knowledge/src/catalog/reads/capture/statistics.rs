use super::CatalogRecipe;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::catalog::reads::statistics;
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
pub struct Statistics;
#[async_trait::async_trait]
impl CatalogRecipe for Statistics {
    type Layout = ();
    const READ: CatalogRead = CatalogRead::Statistics;
    async fn layout<R: SqlServerSession>(&self, _reader: &mut R, _budget: &CollectionBudget) -> Result<()> {
        Ok(())
    }
    fn query(&self, _: &()) -> String {
        statistics::window_sql(crate::catalog::sql::CatalogWindow::Seek)
    }
    fn decode(&self, row: &NativeRow, _: &()) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Statistics(Box::new(crate::catalog::statistics::MssqlStatisticsSnapshot::decode(row)?)))
    }
}
