//! Driver execution for PostgreSQL database session outcome counters; SQL and decoding live in Knowledge.
use super::*;
use culprit_model::{DatabaseIdentity, StateSourceCoverage};
use culprit_postgres_knowledge::connection_outcomes::{DatabaseOutcomes, database_profile};
pub(crate) use culprit_postgres_knowledge::operational::{
    SESSIONS_SOURCE as SOURCE, decode_session_outcomes as decode,
};
use culprit_protocol::ObservationReadContext;
use std::time::SystemTime;

/// The caller retains the existing borrowed client/reader. This function drains one already-budgeted statement;
/// it neither opens/closes another native owner nor uses an earlier probe's process age as the counter lifetime.
pub(crate) async fn acquire<R: QueryRead>(reader: &mut R, target: DatabaseIdentity) -> Result<DatabaseOutcomes> {
    let from = SystemTime::now();
    let rows = reader.query(&culprit_postgres_knowledge::operational::sessions_query(), 2).await?;
    if rows.len() != 1 {
        return Err(invalid());
    }
    let row = decode(&rows[0], &target.database)?;
    let snapshot = DatabaseOutcomes {
        target: target.into(),
        context: ObservationReadContext::collector(from, SystemTime::now())?,
        source: StateSourceCoverage::observed(SOURCE.into(), 1, true),
        observation: Some(row),
    };
    snapshot.originals().is_valid(true, database_profile).then_some(snapshot).ok_or_else(invalid)
}

#[cfg(test)]
pub(crate) mod tests;
