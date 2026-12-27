//! Display a native session and its separately observed primary connection without inferring one from a request.
use super::{MssqlIdleSessionConnection, MssqlSessionContext};
use culprit_check_kit::own_session::{
    OwnSession, RecentClients, RecentPolicy, SessionClient, SessionDatabases, SessionRow, SessionTimes,
};
use culprit_model::{i18n::Message, t};
use culprit_protocol::reports::session_census_report::{SessionCensusField as Field, SessionClientDatabase};

mod recent;
use recent::RecentSession;

impl OwnSession for MssqlSessionContext {
    type Recent<'a> = RecentSession<'a>;

    fn databases(&self) -> SessionDatabases<'_> {
        SessionDatabases {
            session_id: self.session_database_id.as_deref(),
            session_name: self.session_database_name.as_deref(),
            request_id: self.request_database_id.as_deref(),
        }
    }

    /// A reported zero remains visible on the original row but cannot identify a database for aggregation.
    fn client<'a>(&'a self, _: &SessionRow<'a>) -> Option<SessionClient<'a>> {
        Some(SessionClient {
            database: SessionClientDatabase::CurrentSession {
                native_id: self.associated_database_id()?.into(),
                name: self.session_database_name.clone(),
            },
            times: SessionTimes::OffsetFree {
                login: &self.times.login_without_offset,
                last_end: self.times.last_request_end_without_offset.as_deref(),
            },
            elapsed_ms: self.elapsed_ms.as_deref(),
        })
    }

    fn limitation(&self) -> Option<Message> {
        self.idle_connection.as_ref().map(|_| culprit_model::message!("view.session_census.idle_connection.limit"))
    }

    fn recent<'a>() -> Option<RecentClients<'a, Self, RecentSession<'a>>> {
        Some(RecentClients {
            of: Self::recent_session,
            policy: RecentPolicy {
                window_ms: recent::COMPLETION_WINDOW_MS,
                reported_label_policy: recent::REPORTED_LABEL_POLICY,
                excluded_programs: recent::EXCLUDED_PROGRAMS,
                combine: RecentSession::combine,
                disposition: RecentSession::disposition,
                append_fields: |fields, sessions| RecentSession::append_group_fields(fields, sessions.iter().copied()),
            },
        })
    }

    fn fields(&self, _: &SessionRow<'_>) -> Vec<Field> {
        let connection = self.idle_connection.iter().flat_map(MssqlIdleSessionConnection::census_fields);
        let session = [
            Field::number(
                "session_elapsed_ms",
                t!("view.session_census.field.session_elapsed"),
                self.elapsed_ms.as_deref(),
            ),
            Field::text(
                "native_session_state",
                t!("view.session_census.field.native_state"),
                Some(self.native_state.clone()),
            ),
            Field::text(
                "login_established",
                t!("view.session_census.field.login_established"),
                Some(if self.login_established { t!("view.session_census.yes") } else { t!("view.session_census.no") }),
            ),
            Field::text(
                "has_any_current_request",
                t!("view.session_census.field.current_presence"),
                Some(if self.has_current_request {
                    t!("view.session_census.yes")
                } else {
                    t!("view.session_census.no")
                }),
            ),
            Field::number(
                "tds_protocol",
                t!("view.session_census.field.tds_protocol"),
                self.tds_protocol_version.as_deref(),
            ),
            Field::text(
                "native_login_time",
                t!("view.session_census.field.native_login"),
                Some(self.times.login_without_offset.clone()),
            ),
            Field::text(
                "native_last_start",
                t!("view.session_census.field.native_last_start"),
                self.times.last_request_start_without_offset.clone(),
            ),
            Field::text(
                "native_last_end",
                t!("view.session_census.field.native_last_end"),
                self.times.last_request_end_without_offset.clone(),
            ),
            Field::text(
                "request_connection_id",
                t!("view.session_census.field.request_connection"),
                self.request_connection_id.clone(),
            ),
        ];
        connection.chain(session).collect()
    }
}

impl MssqlIdleSessionConnection {
    fn census_fields(&self) -> [Field; 3] {
        let (state, id, at) = match self {
            Self::Observed { connection_id, connected_without_offset } => (
                t!("view.session_census.idle_connection.observed"),
                Some(connection_id.clone()),
                Some(connected_without_offset.clone()),
            ),
            Self::ScopeUnavailable => (t!("view.session_census.idle_connection.scope_unavailable"), None, None),
            Self::Missing => (t!("view.session_census.idle_connection.missing"), None, None),
            Self::Ambiguous => (t!("view.session_census.idle_connection.ambiguous"), None, None),
            Self::VisibilityUnavailable { permitted: Some(false) } => {
                (t!("view.session_census.idle_connection.denied"), None, None)
            }
            Self::VisibilityUnavailable { .. } => {
                (t!("view.session_census.idle_connection.visibility_unknown"), None, None)
            }
        };
        [
            Field::text("idle_connection_state", t!("view.session_census.field.idle_connection_state"), Some(state)),
            Field::text("idle_connection_id", t!("view.session_census.field.idle_connection_id"), id),
            Field::text("idle_connection_connected", t!("view.session_census.field.idle_connection_connected"), at),
        ]
    }
}
