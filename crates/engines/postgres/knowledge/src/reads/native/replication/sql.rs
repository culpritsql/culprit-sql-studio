//! Versioned columns from the existing sender/recovery/slot reads; no connection options are projected.
use super::*;

pub fn query(
    version: u32,
    standby: bool,
    database_oid: &str,
    pause_access: ReplayPauseAccess,
    limit: usize,
) -> Result<String> {
    crate::replication::query(version, standby, database_oid, pause_access, u32::try_from(limit).unwrap_or(u32::MAX))
}
