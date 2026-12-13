//! Match each census participant to its native session metadata and original activity receipt.
use crate::telemetry::{ActivityCensusRead, ActivityFrameEvidence, ActivityObservation, SessionNativeContext};
use culprit_checks::views::session_census::{self, Participant};
use culprit_model::Result;
use culprit_protocol::{
    DiagnosticEvidenceRef,
    reports::session_census_report::{SessionCensusEntry, SessionCensusReport},
};
mod client_groups;

pub fn explain(read: &ActivityCensusRead) -> Result<SessionCensusReport> {
    explain_frame(&read.frame()?)
}

pub fn explain_frame(frame: &ActivityFrameEvidence<'_>) -> Result<SessionCensusReport> {
    let limitation =
        frame.index().by_key().values().find_map(|row| match row.session_context.as_deref()?.native.as_deref()? {
            SessionNativeContext::Mssql(native) => native.idle_connection_limitation(),
            _ => None,
        });
    let read = super::activity_read(frame);
    let clients = client_groups::explain(&read)?;
    session_census::explain(read, clients, |row| row.idle, limitation, entry)
}

fn entry(row: &ActivityObservation, reference: Option<&DiagnosticEvidenceRef>) -> SessionCensusEntry {
    let context = row.session_context.as_deref();
    let native_context = context.and_then(|context| context.native.as_deref());
    let (session_database_id, session_database_name, request_database_id) = match native_context {
        Some(SessionNativeContext::Mssql(native)) => (
            native.session_database_id.as_deref(),
            native.session_database_name.as_deref(),
            native.request_database_id.as_deref(),
        ),
        Some(SessionNativeContext::Postgres(native)) => {
            (native.database_oid.as_deref(), native.database_name.as_deref(), None)
        }
        Some(SessionNativeContext::Mysql(native)) => (None, native.default_database.as_deref(), None),
        None => (None, None, None),
    };

    let mut entry = Participant {
        point: row.activity_identity(),
        context,
        scope: row.scope,
        open_transactions: row.open_transactions,
        session_database_id,
        session_database_name,
        request_database_id,
    }
    .entry(reference);
    match native_context {
        Some(SessionNativeContext::Mssql(native)) => native.append_census_fields(&mut entry.fields),
        Some(SessionNativeContext::Postgres(native)) => {
            culprit_postgres_knowledge::family::activity_point::append_census_fields(
                &mut entry.fields,
                &row.key,
                native.backend_type.as_deref(),
            )
        }
        Some(SessionNativeContext::Mysql(native)) => native.append_census_fields(&mut entry.fields),
        None => (),
    }
    entry
}

#[cfg(test)]
mod tests;
