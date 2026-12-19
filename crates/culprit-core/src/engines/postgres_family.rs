//! Both PostgreSQL wire owners use the same admitted native session context.
//! Knowledge supplies the database facts. Core projects the native union and receipt clock.
use crate::telemetry::{ActivityObservation, SessionNativeContext};
use culprit_checks::views::session_census::client_groups::{SessionFacts, SessionTimes};
use culprit_protocol::reports::session_census_report::SessionCensusField;

pub(super) struct SessionCensus;

impl super::NativeCensus for SessionCensus {
    fn census_participant_databases<'a>(
        &self,
        row: &'a ActivityObservation,
    ) -> (Option<&'a str>, Option<&'a str>, Option<&'a str>) {
        let Some(SessionNativeContext::Postgres(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        else {
            return (None, None, None);
        };
        native.census_databases()
    }

    fn append_session_census_fields(&self, row: &ActivityObservation, fields: &mut Vec<SessionCensusField>) {
        if let Some(SessionNativeContext::Postgres(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        {
            native.append_census_fields(fields, &row.key);
        }
    }

    fn project_session_client<'a>(&self, row: &'a ActivityObservation) -> Option<SessionFacts<'a>> {
        let context = row.session_context.as_deref()?;
        let SessionNativeContext::Postgres(native) = context.native.as_deref()? else {
            return None;
        };
        Some(crate::analysis::views::session_census::build_session_facts(
            row,
            context,
            native.client_database()?,
            SessionTimes::BackendUtc { started: &row.key.session.generation },
            None,
        ))
    }
}
