//! Match each census participant to its native session metadata and original activity receipt.
#[cfg(test)]
use crate::telemetry::SessionNativeContext;
use crate::telemetry::{ActivityCensusRead, ActivityFrameEvidence, ActivityObservation};
use culprit_checks::views::session_census::{self, Participant};
use culprit_model::Result;
use culprit_protocol::{
    DiagnosticEvidenceRef,
    reports::session_census_report::{SessionCensusEntry, SessionCensusReport},
};
mod client_groups;
pub(crate) use client_groups::build_session_facts;

pub fn explain(read: &ActivityCensusRead) -> Result<SessionCensusReport> {
    explain_frame(&read.frame()?)
}

pub fn explain_frame(frame: &ActivityFrameEvidence<'_>) -> Result<SessionCensusReport> {
    let owner = crate::engines::native_spec_for_id(&frame.context().target.engine()).session_census();
    let limitation = owner.session_census_limitation(frame);
    let clients = owner.explain_session_client_groups(frame)?;
    session_census::explain(frame, clients, |row| row.idle, limitation, |row, reference| entry(owner, row, reference))
}

fn entry(
    owner: &dyn crate::NativeCensus,
    row: &ActivityObservation,
    reference: Option<&DiagnosticEvidenceRef>,
) -> SessionCensusEntry {
    let context = row.session_context.as_deref();
    let (session_database_id, session_database_name, request_database_id) = owner.census_participant_databases(row);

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
    owner.append_session_census_fields(row, &mut entry.fields);
    entry
}

#[cfg(test)]
mod tests;
