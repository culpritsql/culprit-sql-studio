//! Session census.

use super::Mssql;
use crate::engines::NativeCensus;

impl NativeCensus for Mssql {
    fn session_census_limitation(
        &self,
        frame: &crate::telemetry::ActivityFrameEvidence<'_>,
    ) -> Option<culprit_model::i18n::Message> {
        frame.index().by_key().values().find_map(|row| match row.session_context.as_deref()?.native.as_deref()? {
            crate::telemetry::SessionNativeContext::Mssql(native) => native.idle_connection_limitation(),
            _ => None,
        })
    }

    fn census_participant_databases<'a>(
        &self,
        row: &'a crate::telemetry::ActivityObservation,
    ) -> (Option<&'a str>, Option<&'a str>, Option<&'a str>) {
        let Some(crate::telemetry::SessionNativeContext::Mssql(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        else {
            return (None, None, None);
        };
        native.census_databases()
    }

    fn append_session_census_fields(
        &self,
        row: &crate::telemetry::ActivityObservation,
        fields: &mut Vec<culprit_protocol::reports::session_census_report::SessionCensusField>,
    ) {
        if let Some(crate::telemetry::SessionNativeContext::Mssql(native)) =
            row.session_context.as_deref().and_then(|ctx| ctx.native.as_deref())
        {
            native.append_census_fields(fields);
        }
    }

    fn explain_session_client_groups(
        &self,
        frame: &crate::telemetry::ActivityFrameEvidence<'_>,
    ) -> culprit_model::Result<culprit_checks::views::session_census::ClientReports> {
        use culprit_checks::views::session_census::client_groups::{
            self, ClientObservation, RecentPolicy, SessionTimes,
        };
        use culprit_mssql::activity::session_context::census::recent::{
            COMPLETION_WINDOW_MS, REPORTED_LABEL_POLICY, RecentSession,
        };
        client_groups::explain(
            frame,
            |row| {
                let context = row.session_context.as_deref()?;
                let crate::telemetry::SessionNativeContext::Mssql(native) = context.native.as_deref()? else {
                    return None;
                };
                let client = row.client.as_ref();
                Some(ClientObservation {
                    facts: crate::analysis::views::session_census::build_session_facts(
                        row,
                        context,
                        native.client_database()?,
                        SessionTimes::OffsetFree {
                            login: &native.times.login_without_offset,
                            last_end: native.times.last_request_end_without_offset.as_deref(),
                        },
                        native.elapsed_ms.as_deref(),
                    ),
                    recent: Some(native.recent_session(context.last_request_end_age_ms, client, &row.session_counters)),
                })
            },
            Some(RecentPolicy {
                window_ms: COMPLETION_WINDOW_MS,
                reported_label_policy: REPORTED_LABEL_POLICY,
                combine: RecentSession::combine,
                disposition: RecentSession::disposition,
                append_fields: |fields, sessions| RecentSession::append_group_fields(fields, sessions.iter().copied()),
            }),
        )
    }
}
