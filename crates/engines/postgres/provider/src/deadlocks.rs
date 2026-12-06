//! Driver execution for PostgreSQL lock-wait and deadlock counter reads; SQL and wording live in Knowledge.
use culprit_model::{Result, plan::DeadlockReport};
use culprit_pgwire::WireClient;
use culprit_postgres_knowledge::lock_capture;
use culprit_protocol::activity::LockWait;
use std::convert::Infallible;

use crate::rows::query;

pub(crate) async fn lock_waits(client: &WireClient) -> Result<Vec<LockWait<Infallible>>> {
    let rows = query(client, lock_capture::LOCK_WAITS_SQL).await?;
    Ok(lock_capture::decode_lock_waits(&rows))
}

pub(crate) async fn recent(client: &mut impl crate::read::QueryRead, since_hours: f64) -> Result<DeadlockReport> {
    let row = crate::read::query_one(client, &lock_capture::deadlocks_sql()).await?;
    Ok(lock_capture::decode_deadlock_report(row.as_ref(), since_hours))
}
