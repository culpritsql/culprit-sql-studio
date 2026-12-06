use crate::telemetry::{StatementGrantSnapshot, StatementGrantStatistics};
use culprit_model::{Result, locate_error};
pub(crate) use culprit_mssql::memory_grant::GrantUse;

pub(crate) struct GrantCase<'a> {
    pub snapshot: &'a StatementGrantSnapshot,
    pub row: &'a StatementGrantStatistics,
    pub snapshot_key: String,
    pub observation_key: String,
    pub entry_key: String,
    pub usage: GrantUse,
}

/// Keep every read separate. Even matching cache identities do not make overlapping reads additive.
pub(crate) fn read_cases(snapshot: &StatementGrantSnapshot, read_complete: bool) -> Result<Vec<GrantCase<'_>>> {
    if !snapshot.is_valid_read(read_complete) {
        return Err(locate_error!(super::invalid()));
    }
    let snapshot_key = snapshot.key()?;
    snapshot
        .observations
        .iter()
        .map(|row| {
            Ok(GrantCase {
                snapshot,
                row,
                snapshot_key: snapshot_key.clone(),
                observation_key: row.context.identity.key()?,
                entry_key: snapshot.entry_key(row)?,
                usage: culprit_mssql::memory_grant::usage(&culprit_mssql::memory_grant::grant_counters(row)),
            })
        })
        .collect()
}
