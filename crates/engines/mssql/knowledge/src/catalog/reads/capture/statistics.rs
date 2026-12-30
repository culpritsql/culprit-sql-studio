use super::{CatalogRecipe, ObjectsOf};
use crate::catalog::capture::CatalogRow;
use crate::catalog::reads::statistics;
use crate::catalog::sql::CatalogWindow;
use crate::row::{NativeRow, RowError};
use culprit_model::GrammarProfile;
use culprit_protocol::CollectionBudget;
pub struct Statistics;
impl CatalogRecipe for Statistics {
    type Layout = ();
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::TABLES);
    fn layouts(_: &CollectionBudget) -> Vec<()> {
        vec![()]
    }
    fn query(_: &(), window: CatalogWindow) -> String {
        statistics::window_sql(window)
    }
    fn decode(row: &NativeRow, _: &(), _: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Statistics(Box::new(crate::catalog::statistics::MssqlStatisticsSnapshot::decode(row)?)))
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}
