use super::CatalogRecipe;
use crate::catalog::capture::{CatalogRead, CatalogRow};
use crate::catalog::reads::statistics;
use crate::catalog::sql::CatalogWindow;
use crate::reads::WithoutRights;
use crate::row::{NativeRow, RowError};
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::CollectionBudget;
pub struct Statistics;
#[async_trait::async_trait]
impl CatalogRecipe for Statistics {
    type Layout = ();
    type Row = CatalogRow;
    const SOURCE: &'static str = CatalogRead::Statistics.source();
    const WITHOUT_RIGHTS: WithoutRights = WithoutRights::ObjectsHidden;
    const LIST: Option<CatalogRead> = Some(CatalogRead::Statistics);
    async fn layout<R: SqlServerSession>(&self, _reader: &mut R, _budget: &CollectionBudget) -> Result<()> {
        Ok(())
    }
    fn query(&self, _: &(), window: CatalogWindow) -> String {
        statistics::window_sql(window)
    }
    fn decode(&self, row: &NativeRow, _: &()) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Statistics(Box::new(crate::catalog::statistics::MssqlStatisticsSnapshot::decode(row)?)))
    }
}
