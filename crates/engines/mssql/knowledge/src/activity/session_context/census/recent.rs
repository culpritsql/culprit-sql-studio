//! A recent client is a consistent session across all MARS rows. Its request connections are separate observations.
use super::{Field, MssqlIdleSessionConnection, MssqlSessionContext, SessionRow, t};
use culprit_model::{ClientName, Counter};
use culprit_protocol::reports::session_census_report::RecentClientDisposition;
use std::collections::BTreeSet;

pub(super) const COMPLETION_WINDOW_MS: u32 = 3_600_000;
pub(super) const REPORTED_LABEL_POLICY: &str = "culprit-reported-client-tools-v1";
/// What such a program calls itself begins with one of these, in any case.
pub(super) const EXCLUDED_PROGRAMS: &[&str] =
    &["Microsoft SQL Server Management Studio", "SqlServerExtension", "azdata"];

pub struct RecentSession<'a> {
    client: ClientDetails<'a>,
    request_connections: Vec<&'a str>,
}

#[derive(PartialEq, Eq)]
struct ClientDetails<'a> {
    last_end_age_ms: Option<Counter>,
    application: Option<&'a str>,
    login: Option<ClientName>,
    protocol: Option<&'a str>,
    physical_reads: Option<Counter>,
    idle_connection: Option<&'a MssqlIdleSessionConnection>,
}

impl MssqlSessionContext {
    pub(super) fn recent_session<'a>(&'a self, row: &SessionRow<'a>) -> RecentSession<'a> {
        let client = row.client;
        RecentSession {
            client: ClientDetails {
                last_end_age_ms: row.last_request_end_age_ms,
                application: client.and_then(|client| client.application.as_deref()),
                login: client.and_then(|client| client.user.as_ref()).map(ClientName::shown),
                protocol: self.tds_protocol_version.as_deref(),
                physical_reads: row.counters.physical_reads,
                idle_connection: self.idle_connection.as_ref(),
            },
            request_connections: self.request_connection_id.as_deref().into_iter().collect(),
        }
    }
}

impl<'a> RecentSession<'a> {
    /// Merge rows already bound to one session generation. Disagreement withdraws only this derived view.
    pub fn combine(mut self, other: Self) -> Option<Self> {
        if self.client != other.client {
            return None;
        }
        self.request_connections.extend(other.request_connections);
        Some(self)
    }

    pub fn disposition(&self) -> RecentClientDisposition {
        let program = self.client.application;
        if program.is_some_and(excluded_label) {
            return RecentClientDisposition::Excluded;
        }
        match self.client.last_end_age_ms {
            Some(age) if age.get() >= u64::from(COMPLETION_WINDOW_MS) => RecentClientDisposition::OutsideWindow,
            Some(_) if program.is_some() => RecentClientDisposition::Recent,
            _ => RecentClientDisposition::Unknown,
        }
    }

    /// Count distinct request connection tokens across the whole group, independently of idle-session primaries.
    pub fn append_group_fields<'s>(fields: &mut Vec<Field>, sessions: impl Iterator<Item = &'s Self> + Clone)
    where
        'a: 's,
    {
        let mut logins = Observations::default();
        let mut protocols = Observations::default();
        let mut primary = Observations::default();
        let mut request_connections = BTreeSet::<&str>::new();
        for session in sessions.clone() {
            logins.observe(session.client.login.as_deref());
            protocols.observe(session.client.protocol);
            primary.observe(match session.client.idle_connection {
                Some(MssqlIdleSessionConnection::Observed { connection_id, .. }) => Some(connection_id),
                _ => None,
            });
            request_connections.extend(session.request_connections.iter().copied());
        }

        fields.extend([
            Field::text("reported_login", t!("view.session_census.field.login"), logins.unanimous()),
            Field::number(
                "reported_login_labels",
                t!("view.session_census.recent.field.logins"),
                Some(&logins.distinct.len().to_string()),
            ),
            Field::number(
                "unknown_login_sessions",
                t!("view.session_census.recent.field.unknown_logins"),
                Some(&logins.missing.to_string()),
            ),
            Field::text("native_tds_protocol", t!("view.session_census.field.tds_protocol"), protocols.unanimous()),
            Field::number(
                "native_tds_codes",
                t!("view.session_census.recent.field.protocols"),
                Some(&protocols.distinct.len().to_string()),
            ),
            Field::number(
                "unknown_tds_sessions",
                t!("view.session_census.recent.field.unknown_protocols"),
                Some(&protocols.missing.to_string()),
            ),
            Field::total(
                "session_physical_reads",
                t!("view.session_census.field.session_physical_reads"),
                sessions.map(|session| session.client.physical_reads),
            ),
            Field::number(
                "known_idle_primary_connections",
                t!("view.session_census.recent.field.primary_connections"),
                Some(&primary.distinct.len().to_string()),
            ),
            Field::number(
                "unconfirmed_primary_sessions",
                t!("view.session_census.recent.field.unknown_primary"),
                Some(&primary.missing.to_string()),
            ),
            Field::number(
                "request_connection_tokens",
                t!("view.session_census.recent.field.request_connections"),
                Some(&request_connections.len().to_string()),
            ),
        ]);
    }
}

#[derive(Default)]
struct Observations<'a> {
    distinct: BTreeSet<&'a str>,
    missing: usize,
}

impl<'a> Observations<'a> {
    fn observe(&mut self, value: Option<&'a str>) {
        if let Some(value) = value {
            self.distinct.insert(value);
        } else {
            self.missing += 1;
        }
    }

    fn unanimous(&self) -> Option<String> {
        self.distinct.first().filter(|_| self.missing == 0 && self.distinct.len() == 1).map(|value| (*value).to_owned())
    }
}

fn excluded_label(program: &str) -> bool {
    let begins = |name: &&str| program.get(..name.len()).is_some_and(|start| start.eq_ignore_ascii_case(name));
    EXCLUDED_PROGRAMS.iter().any(begins)
}

#[cfg(test)]
mod tests;
