//! When sessions logged in, as a moment that can be compared with the times of the reads. SQL Server says it in its local
//! time and without an offset. In Azure SQL Database that clock is always UTC, and nowhere else is it asked here: after a
//! change of the clock, an earlier login can look later, or the other way round.
use super::Context;
use crate::row::{NativeRow, optional_text};
use culprit_model::{NativeActivityIdentity, UtcInstant, time::parse_local_time};

/// The two clocks are read one after the other. Every offset is far longer than that.
const SAME_CLOCK_SECONDS: i64 = 60;

/// Whether the server's local clock was UTC when this row was read.
pub(super) fn clock_is_utc(row: &NativeRow) -> bool {
    let utc = text(row, "observed_at").and_then(|at| UtcInstant::parse(&at).ok());
    let local = text(row, "native_observed_at").and_then(|at| parse_local_time(&at));
    utc.zip(local)
        .is_some_and(|(utc, local)| (utc.datetime().naive_utc() - local).num_seconds().abs() < SAME_CLOCK_SECONDS)
}

/// When the collector's own connection logged in.
pub(super) fn own(row: &NativeRow) -> Option<UtcInstant> {
    text(row, "collector_login_without_offset").filter(|_| clock_is_utc(row)).and_then(|login| moment(&login))
}

/// The same for a session that the read of `context` listed.
pub(super) fn other(context: &Context, session: &NativeActivityIdentity) -> Option<UtcInstant> {
    context.clock_is_utc.then(|| moment(&session.generation)).flatten()
}

/// `None` for a session that is still logging in: "Sessions that aren't fully logged in when this DMV is queried, appear
/// with a login time of 1900-01-01." That would be before every restart.
/// <https://learn.microsoft.com/en-us/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-sessions-transact-sql>
fn moment(login: &str) -> Option<UtcInstant> {
    let login = Some(login).filter(|login| culprit_mssql_portable::is_established_login_time(login))?;
    UtcInstant::from_millis(parse_local_time(login)?.and_utc().timestamp_millis()).ok()
}

/// Not every read of the server's authority asks for these columns.
fn text(row: &NativeRow, column: &str) -> Option<String> {
    let has_it = row.columns().any(|(name, _)| name == column);
    has_it.then(|| optional_text(row, column).ok().flatten()).flatten()
}

#[cfg(test)]
mod tests;
