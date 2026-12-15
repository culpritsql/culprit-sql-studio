//! Project each native client and its own acquisition clocks onto the original session census.
use crate::telemetry::{ActivityObservation, ActivitySessionContext};
use culprit_checks::views::session_census::client_groups::{SessionFacts, SessionTimes};
use culprit_protocol::reports::session_census_report::{SessionClientDatabase, SessionClientGroupKey};

pub(crate) fn build_session_facts<'a>(
    row: &'a ActivityObservation,
    context: &'a ActivitySessionContext,
    database: SessionClientDatabase,
    times: SessionTimes<'a>,
    elapsed_ms: Option<&'a str>,
) -> SessionFacts<'a> {
    let client = row.client.as_ref();
    SessionFacts {
        key: SessionClientGroupKey {
            database,
            host: client.and_then(|client| client.host.clone()),
            application: client.and_then(|client| client.application.clone()),
            library: context.client_library.clone(),
        },
        times,
        elapsed_ms,
        logical_reads: row.session_counters.logical_reads.as_deref(),
        writes: row.session_counters.writes.as_deref(),
    }
}

#[cfg(test)]
mod tests;
