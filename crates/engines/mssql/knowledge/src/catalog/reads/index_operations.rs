//! One database-scoped native relation supplies scan projections and streamed index observations.
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod layout;
pub mod targeted;
use crate::catalog::index_operations::{MssqlIndexOperations, summary};
use crate::row::{NativeRow, RowError, decode_rows};
use crate::session::SqlServerSession;
use crate::sources::{FORWARDED_FETCHES, INDEX_CONTENTION};
use culprit_model::{Result, Source, coverage::UnreadCount};
pub use layout::{Layout, select_sql};

pub fn decode(row: &NativeRow, layout: &Layout) -> Result<MssqlIndexOperations, RowError> {
    MssqlIndexOperations::decode(row, layout.counters())
}

pub const MAX_APPLICATION_ROWS: usize = 10_000;
pub struct ApplicationRead {
    pub summary: summary::Summary,
    unread_counts: Vec<UnreadCount>,
}
impl ApplicationRead {
    /// One statement answers for two sources of a scan. A gap belongs to the one that shows its counter.
    pub fn unread_counts(&self, source: &Source) -> Vec<UnreadCount> {
        let owner = |gap: &UnreadCount| match gap.column.as_str() {
            "forwarded_fetch_count" => &FORWARDED_FETCHES,
            _ => &INDEX_CONTENTION,
        };
        self.unread_counts.iter().filter(|gap| owner(gap).name == source.name).cloned().collect()
    }
}
pub async fn application<R: SqlServerSession>(reader: &mut R) -> Result<ApplicationRead> {
    let layout = Layout::read(reader).await?.for_application();
    let rows = super::bounded_rows(reader, &select_sql(&layout), MAX_APPLICATION_ROWS).await?;
    let mut unread_counts = Vec::new();
    let decoded = decode_rows(&rows, &mut unread_counts, |row| decode(row, &layout))?;
    Ok(ApplicationRead { summary: summary::summarize(&decoded)?, unread_counts })
}

#[cfg(test)]
mod tests;
