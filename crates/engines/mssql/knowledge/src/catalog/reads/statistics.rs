//! The same native statistics rows feed app maintenance checks and background observations.
use super::capture::{CatalogRecipe, ObjectsOf};
use crate::catalog::capture::CatalogRow;
use crate::catalog::sql::CatalogWindow;
use crate::catalog::statistics::MssqlStatisticsSnapshot;
use crate::row::{NativeRow, RowError, decode_rows, optional_text};
use crate::session::SqlServerSession;
use culprit_model::{GrammarProfile, Result, catalog::StatisticsInfo, coverage::UnreadCount};
use culprit_protocol::CollectionBudget;

pub const APPLICATION_STATISTICS: usize = 10_000;
pub use crate::catalog::sql::CATALOG_CHANGED;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub fn select_sql() -> String {
    window_sql(CatalogWindow::All)
}

pub(crate) fn window_sql(window: CatalogWindow) -> String {
    crate::catalog::sql::statistics(&crate::sql_time::utc_local_iso("sp.last_updated"), window)
}

pub struct StatisticsRead {
    pub statistics: Vec<StatisticsInfo>,
    pub properties_complete: bool,
    pub unread_counts: Vec<UnreadCount>,
}
pub async fn application<R: SqlServerSession>(reader: &mut R) -> Result<StatisticsRead> {
    let rows = super::bounded_rows(reader, &select_sql(), APPLICATION_STATISTICS).await?;
    let (mut properties_complete, mut unread_counts) = (true, Vec::new());
    let statistics = decode_rows(&rows, &mut unread_counts, |row| {
        let native = MssqlStatisticsSnapshot::decode(row)?;
        properties_complete &= native.properties_available;
        Ok(native.into_statistics_info(optional_text(row, "display_updated_at")?))
    })?;
    Ok(StatisticsRead { statistics, properties_complete, unread_counts })
}

pub struct Statistics;
impl CatalogRecipe for Statistics {
    type Layout = ();
    type Row = CatalogRow;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::TABLES);
    fn layouts(_: &CollectionBudget) -> Vec<()> {
        vec![()]
    }
    fn query(_: &(), window: CatalogWindow) -> String {
        window_sql(window)
    }
    fn decode(row: &NativeRow, _: &(), _: &GrammarProfile) -> Result<CatalogRow, RowError> {
        Ok(CatalogRow::Statistics(Box::new(MssqlStatisticsSnapshot::decode(row)?)))
    }
    fn is_whole(row: &CatalogRow) -> bool {
        row.complete_scope()
    }
}

#[cfg(test)]
mod tests;
