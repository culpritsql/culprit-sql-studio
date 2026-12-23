//! Project each native client and its own acquisition clocks onto the original session census.
use crate::telemetry::{ActivityObservation, ActivitySessionContext};
use culprit_checks::views::session_census::client_groups::{SessionFacts, SessionTimes};
use culprit_model::{ClientName, plan::ActivityClient};
use culprit_protocol::reports::session_census_report::{SessionClientDatabase, SessionClientGroupKey};

pub(crate) fn build_session_facts<'a>(
    row: &'a ActivityObservation,
    context: &'a ActivitySessionContext,
    database: SessionClientDatabase,
    times: SessionTimes<'a>,
    elapsed_ms: Option<&'a str>,
) -> SessionFacts<'a> {
    // Clean the names before they are the key, or two groups with different passwords would look the same.
    let client = row.client.as_ref().map(ActivityClient::shown).unwrap_or_default();
    SessionFacts {
        key: SessionClientGroupKey {
            database,
            host: client.host,
            application: client.application,
            library: context.client_library.as_ref().map(ClientName::shown),
        },
        times,
        elapsed_ms,
        logical_reads: row.session_counters.logical_reads,
        writes: row.session_counters.writes,
    }
}

#[cfg(test)]
mod tests;
