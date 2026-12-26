//! The same native statistics rows feed app maintenance checks and background observations.
use crate::catalog::sql::CatalogWindow;
use crate::catalog::statistics::MssqlStatisticsSnapshot;
use crate::row::{decode_rows, optional_text};
use crate::session::SqlServerSession;
use culprit_model::{Result, catalog::StatisticsInfo, coverage::UnreadCount};

pub const APPLICATION_STATISTICS: usize = 10_000;
pub use crate::catalog::sql::CATALOG_CHANGED;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub fn select_sql() -> String {
    window_sql(CatalogWindow::FromStart)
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

#[cfg(test)]
mod tests;
