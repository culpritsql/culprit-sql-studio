//! A census can always describe a portable participant. Owners can append native fields,
//! explain client grouping and state limitations supported by the captured frame.
use crate::telemetry::{ActivityFrameEvidence, ActivityObservation};
use culprit_checks::views::session_census::{
    ClientReports,
    client_groups::{self, ClientObservation, SessionFacts},
};
use culprit_protocol::reports::session_census_report::SessionCensusField;

pub(super) struct PortableCensus;
impl NativeCensus for PortableCensus {}

pub trait NativeCensus: Send + Sync {
    /// Optional owner-specific session census limitation derived from captured native session rows.
    fn session_census_limitation(&self, _frame: &ActivityFrameEvidence<'_>) -> Option<culprit_model::i18n::Message> {
        None
    }

    /// `(session_database_id, session_database_name, request_database_id)` recorded on a census participant.
    fn census_participant_databases<'a>(
        &self,
        _row: &'a ActivityObservation,
    ) -> (Option<&'a str>, Option<&'a str>, Option<&'a str>) {
        (None, None, None)
    }

    /// Append owner-specific native fields to a session census entry.
    fn append_session_census_fields(&self, _row: &ActivityObservation, _fields: &mut Vec<SessionCensusField>) {}

    /// Project a census row's client grouping facts for this engine.
    fn project_session_client<'a>(&self, _row: &'a ActivityObservation) -> Option<SessionFacts<'a>> {
        None
    }

    /// Explain client groups and (when supported by this engine) recent client activity for a session census frame.
    fn explain_session_client_groups(&self, frame: &ActivityFrameEvidence<'_>) -> culprit_model::Result<ClientReports> {
        client_groups::explain(
            frame,
            |row| {
                Some(ClientObservation {
                    facts: self.project_session_client(row)?,
                    recent: None::<std::convert::Infallible>,
                })
            },
            None,
        )
    }
}
