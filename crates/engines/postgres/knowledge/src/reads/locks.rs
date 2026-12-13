//! Lock waits and deadlock counters over a caller-owned session.
use crate::lock_capture;
use culprit_model::{Result, plan::DeadlockReport};
use culprit_protocol::activity::LockWait;
use culprit_protocol::text_query::{QueryRead, query, query_one};
use std::convert::Infallible;

pub async fn lock_waits(client: &mut impl QueryRead) -> Result<Vec<LockWait<Infallible>>> {
    let rows = query(client, lock_capture::LOCK_WAITS_SQL).await?;
    Ok(lock_capture::decode_lock_waits(&rows))
}

pub async fn recent(client: &mut impl QueryRead, since_hours: f64) -> Result<DeadlockReport> {
    let row = query_one(client, &lock_capture::deadlocks_sql()).await?;
    Ok(lock_capture::decode_deadlock_report(row.as_ref(), since_hours))
}
