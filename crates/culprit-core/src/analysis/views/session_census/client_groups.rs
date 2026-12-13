//! Project each native client and its own acquisition clocks onto the original session census.
use crate::telemetry::{ActivityObservation, SessionNativeContext};
use culprit_checks::views::{
    activity::ActivityRead,
    session_census::{
        ClientReports,
        client_groups::{self, ClientObservation, RecentPolicy, SessionFacts, SessionTimes},
    },
};
use culprit_mssql::activity::session_context::census::recent::{
    COMPLETION_WINDOW_MS, REPORTED_LABEL_POLICY, RecentSession,
};
use culprit_protocol::reports::session_census_report::SessionClientGroupKey;

pub(super) fn explain(frame: &ActivityRead<'_, '_, ActivityObservation>) -> culprit_model::Result<ClientReports> {
    client_groups::explain(
        frame,
        project,
        RecentPolicy {
            window_ms: COMPLETION_WINDOW_MS,
            reported_label_policy: REPORTED_LABEL_POLICY,
            combine: RecentSession::combine,
            disposition: RecentSession::disposition,
            append_fields: |fields, sessions| RecentSession::append_group_fields(fields, sessions.iter().copied()),
        },
    )
}

fn project(row: &ActivityObservation) -> Option<ClientObservation<'_, RecentSession<'_>>> {
    let context = row.session_context.as_deref()?;
    let client = row.client.as_ref();
    let (database, times, elapsed_ms, recent) = match context.native.as_deref()? {
        SessionNativeContext::Mssql(native) => (
            native.client_database()?,
            SessionTimes::OffsetFree {
                login: &native.times.login_without_offset,
                last_end: native.times.last_request_end_without_offset.as_deref(),
            },
            native.elapsed_ms.as_deref(),
            Some(native.recent_session(context.last_request_end_age_ms.as_deref(), client, &row.session_counters)),
        ),
        SessionNativeContext::Postgres(native) => (
            culprit_postgres_knowledge::family::activity_point::client_database(
                native.backend_type.as_deref(),
                native.database_oid.as_deref(),
                native.database_name.as_deref(),
            )?,
            SessionTimes::BackendUtc { started: &row.key.session.generation },
            None,
            None,
        ),
        SessionNativeContext::Mysql(native) => {
            (native.client_database(row.command.as_deref())?, SessionTimes::Unavailable, None, None)
        }
    };
    Some(ClientObservation {
        facts: SessionFacts {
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
        },
        recent,
    })
}

#[cfg(test)]
mod tests;
