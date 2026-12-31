//! What a read loses when nobody shows it the finished runs of a plan: only their numbers.
//!
//! They come from sys.dm_exec_query_stats. That view can take longer than everything else that a read asks, and a pool shows
//! it only to a role on the server. So a read that also has a text or a plan asks for them in a statement of its own.
use crate::{request_work::original::MssqlRunsMissing, rights, session::SqlServerSession};
use culprit_model::{Error, ErrorCode, Result, error::SourceRefusal};
use culprit_protocol::slow_source;
use std::time::Duration;

/// The reason if only these numbers are missing, and otherwise the error, which costs the whole read. `connection` is the
/// one that the statement was sent to.
pub fn why_missing(
    io: &impl SqlServerSession,
    connection: Option<u64>,
    time_limit: Duration,
    error: Error,
) -> Result<MssqlRunsMissing> {
    let goes_on = io.still_holds(connection);
    let reason = crate::session::missing_reason(error.clone());
    let late = slow_source::gap("sys.dm_exec_query_stats", &reason, time_limit, goes_on);
    if let Some(limit_ms) = late.and_then(|gap| gap.time_limit_ms) {
        return Ok(MssqlRunsMissing::NotInTime { limit_ms });
    }
    if goes_on && error.code == ErrorCode::PermissionDenied {
        return Ok(MssqlRunsMissing::Refused { refusal: SourceRefusal::missing_right(rights::FINISHED_RUNS.named) });
    }
    Err(error)
}

#[cfg(test)]
mod tests;
