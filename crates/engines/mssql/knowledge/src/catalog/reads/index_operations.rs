//! One database-scoped native relation supplies scan projections and streamed index observations.
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod layout;
pub mod targeted;
use crate::catalog::index_operations::{MssqlIndexOperations, summary};
use crate::session::SqlServerSession;
use culprit_model::Result;
pub use layout::{Layout, select_sql};

pub fn decode(row: &crate::row::NativeRow, layout: &Layout) -> Result<MssqlIndexOperations> {
    MssqlIndexOperations::decode(row, layout.counters())
}

pub const MAX_APPLICATION_ROWS: usize = 10_000;
pub async fn application<R: SqlServerSession>(reader: &mut R) -> Result<summary::Summary> {
    let layout = Layout::read(reader).await?.for_application();
    let rows = super::bounded_rows(reader, &select_sql(&layout), MAX_APPLICATION_ROWS).await?;
    let decoded = rows.iter().map(|row| decode(row, &layout)).collect::<Result<Vec<_>>>()?;
    summary::summarize(&decoded)
}

#[cfg(test)]
mod tests;
