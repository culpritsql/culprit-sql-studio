//! Resource observations and optional-read admission shared by all session consumers.
pub mod counters;
pub mod history;
pub mod instance_admission;
pub mod memory_clerks;
pub mod numa_nodes;
pub mod performance;
pub mod processors;
pub mod schedulers;
pub mod storage_io;
pub mod tempdb_metadata_memory;
use crate::resources::database_history::Sample;
use crate::row::{invalid_data, text};
use crate::session::{ReadResult, SqlServerSession};
use chrono::{DateTime, Utc};
pub mod admission;
pub mod sql;
pub struct Latest {
    pub sample: Sample,
    pub observed_at: DateTime<Utc>,
}
impl Latest {
    pub fn age_seconds(&self) -> Option<i64> {
        let at = DateTime::parse_from_rfc3339(&self.sample.at).ok()?.with_timezone(&Utc);
        (at <= self.observed_at).then(|| (self.observed_at - at).num_seconds())
    }
}
pub async fn latest<R: SqlServerSession>(io: &mut R) -> ReadResult<Option<Latest>> {
    let rows = io.query(&sql::DATABASE.latest(), vec![], 1).await?;
    if rows.len() > 1 {
        return Err(invalid_data().into());
    }
    rows.first()
        .map(|row| {
            Ok(Latest {
                sample: Sample::decode_utilization(row)?,
                observed_at: DateTime::parse_from_rfc3339(&text(row, "observed_at")?)
                    .map_err(|_| invalid_data())?
                    .with_timezone(&Utc),
            })
        })
        .transpose()
}
