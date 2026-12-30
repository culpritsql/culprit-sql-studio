//! Who has the connections of a server, asked together with its counter of refused ones.
//!
//! The server doesn't say who had them when it refused somebody. So this is the state of one moment shortly after, and what
//! follows from it is only what that moment proves.
use crate::{
    reads::{Flavor, NativeEvidenceRow},
    server_clock,
};
use culprit_model::{
    ClientName, Counter, MeasurementScope, NativeIdentity, Result, StateSourceCoverage,
    i18n::{Message, MessageValue},
    message,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    parse_utc_instant,
    plan::digest,
};
use culprit_protocol::{DiagnosticEvidenceRef, derived_diagnosis::responsibility::PartName};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

pub const SOURCE: &str = "connections-by-client";
/// The largest ones. The server's own number of connections stands beside them.
const MOST_CLIENTS: usize = 20;
const LIMIT: &str = "max_connections";

/// The connections of each application and login. `performance_schema.threads` can be read without holding up anybody who
/// connects, and only `performance_schema` knows the applications. Without it, the process list has the logins.
pub(crate) fn query(flavor: Flavor, instrumented: bool) -> String {
    let status = match flavor {
        Flavor::Mysql => "performance_schema.global_status",
        Flavor::Mariadb => "information_schema.GLOBAL_STATUS",
    };
    let sessions = if instrumented {
        "SELECT t.PROCESSLIST_USER AS login, t.PROCESSLIST_HOST AS client_host, LEFT(a.ATTR_VALUE,255) AS application,
                COUNT(*) AS n
           FROM performance_schema.threads t
           LEFT JOIN (SELECT PROCESSLIST_ID, ATTR_VALUE FROM performance_schema.session_connect_attrs
                       WHERE ATTR_NAME='program_name' LIMIT 100000) a ON a.PROCESSLIST_ID=t.PROCESSLIST_ID
          WHERE t.TYPE='FOREGROUND' AND t.PROCESSLIST_ID IS NOT NULL AND NOT t.PROCESSLIST_COMMAND<=>'Daemon'
            AND NOT t.PROCESSLIST_USER<=>'system user' AND t.NAME NOT LIKE 'thread/sql/slave%'
            AND t.NAME NOT LIKE 'thread/sql/replica%'"
            .to_owned()
    } else {
        format!(
            "SELECT NULLIF(p.USER,'unauthenticated user') AS login, {host} AS client_host, NULL AS application,
                COUNT(*) AS n
           FROM information_schema.PROCESSLIST p
          WHERE p.COMMAND<>'Daemon' AND p.USER<>'system user'",
            host = without_port("p.HOST")
        )
    };
    let names = if instrumented { "'shown'" } else { "IF(@@GLOBAL.performance_schema,'not-allowed','switched-off')" };
    format!(
        "/* culprit */ SELECT c.login, c.application, CAST(SUM(c.n) AS UNSIGNED) AS connections,
            SUBSTRING_INDEX(GROUP_CONCAT(COALESCE(c.client_host,'') ORDER BY c.n DESC, c.client_host SEPARATOR ','),',',1)
                AS busiest_host, MAX(c.n) AS of_busiest_host, {names} AS names,
            @@GLOBAL.max_connections AS allowed, MAX(s.open_now) AS open_now, MAX(s.most) AS most_open,
            DATE_FORMAT({most_open_at},'%Y-%m-%dT%H:%i:%sZ') AS most_open_at
         FROM ({sessions}
          GROUP BY login, client_host, application LIMIT 100000) c
         JOIN (SELECT MAX(IF(VARIABLE_NAME='Threads_connected',CAST(VARIABLE_VALUE AS UNSIGNED),NULL)) AS open_now,
                MAX(IF(VARIABLE_NAME='Max_used_connections',CAST(VARIABLE_VALUE AS UNSIGNED),NULL)) AS most,
                CAST(MAX(IF(VARIABLE_NAME='Max_used_connections_time',VARIABLE_VALUE,NULL)) AS DATETIME) AS most_at
           FROM {status} WHERE VARIABLE_NAME IN ('Threads_connected','Max_used_connections','Max_used_connections_time')) s
         GROUP BY c.login, c.application ORDER BY connections DESC, c.login, c.application LIMIT {MOST_CLIENTS}",
        most_open_at = peak(flavor, "MAX(s.most_at)")
    )
}

/// When the most connections were open, in UTC. MySQL shows it in the zone of the session, MariaDB by the server's own
/// clock. MySQL has it since 5.7, MariaDB since 11.0.
pub(crate) fn peak(flavor: Flavor, shown: &str) -> String {
    match flavor {
        Flavor::Mysql => shown.to_owned(),
        Flavor::Mariadb => server_clock::utc(shown),
    }
}

/// The process list has the port behind the host, also behind an IPv6 address.
pub(crate) fn without_port(host: &str) -> String {
    format!(
        "IF({host} LIKE '%:%',LEFT({host},CHAR_LENGTH({host})-CHAR_LENGTH(SUBSTRING_INDEX({host},':',-1))-1),{host})"
    )
}

/// A client with what the server counted beside it. The names can have a password in them, so they are cleaned first.
pub(crate) fn counter_set(row: &impl NativeEvidenceRow) -> Result<NativeCounterSet> {
    let count = |field| row.unsigned(field)?.ok_or_else(crate::invalid);
    let gauge = |name: &str, value| {
        NativeCounterSample::gauge(name, value, CounterUnit::Count, MeasurementScope::Server, SOURCE, name)
    };
    let mut counters = vec![];
    for name in ["connections", "of_busiest_host", "open_now", "allowed", "most_open"] {
        counters.push(gauge(name, count(name)?));
    }
    let mut properties = BTreeMap::new();
    for name in ["login", "application", "busiest_host"] {
        if let Some(named) = row.native_text(name)?.filter(|named| !named.is_empty()) {
            properties.insert(name.into(), ClientName::from(named).into());
        }
    }
    if let Some(at) = row.native_text("most_open_at")? {
        properties.insert("most_open_at".into(), at);
    }
    properties.insert("names".into(), row.native_text("names")?.ok_or_else(crate::invalid)?);
    // Two names can differ only in what isn't shown of them.
    let native = |name| Ok::<_, culprit_model::Error>(row.native_text(name)?.unwrap_or_default());
    let identity = NativeIdentity::new(digest(format!("{}\n{}", native("login")?, native("application")?).as_bytes()));
    let scope = MeasurementScope::Server;
    let set = NativeCounterSet { identity, scope, counters, ratios: vec![], ratio_gaps: vec![], properties };
    set.is_valid().then_some(set).ok_or_else(crate::invalid)
}

/// Whether the applications have a name here.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum ApplicationNames {
    Shown,
    /// `performance_schema` is off.
    SwitchedOff,
    /// The login may not read `performance_schema`.
    NotAllowed,
}

/// The connections with the same application and the same login.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ConnectionClient {
    /// `None` if they aren't logged in yet.
    pub login: Option<ClientName>,
    /// `None` if it doesn't say its name, or if the server can't show it.
    pub application: Option<ClientName>,
    pub connections: Counter,
    /// The host that has the most of them, and how many.
    pub host: Option<ClientName>,
    pub of_host: Counter,
}

/// The most connections that were open at one time since the server counts them.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MostConnections {
    pub open: Counter,
    pub at: String,
}

/// The connections of the server at the moment of a read.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct ConnectionsInUse {
    pub at: String,
    pub allowed: Counter,
    pub open: Counter,
    pub most: Option<MostConnections>,
    pub applications: ApplicationNames,
    pub largest: ConnectionClient,
    /// So many are surely not more of the largest client's: they are listed, or a client that is no larger has them.
    pub placed: Counter,
    pub reference: DiagnosticEvidenceRef,
}

/// Who had the connections after somebody was refused.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum ConnectionClients {
    Seen {
        in_use: Box<ConnectionsInUse>,
        /// What the list lacks.
        gap: Option<Box<StateSourceCoverage>>,
    },
    /// `None` if the read didn't ask for them.
    Unseen { gap: Option<Box<StateSourceCoverage>> },
}

/// What one moment says about who had the connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Share {
    /// One client had more than half of all that the server allows. All others together had less than that, so no other can
    /// have had more.
    StoodOut,
    /// Nobody had more than half, not even if everything that isn't placed belongs to the largest.
    Even,
    /// Connections were closed again, or not everybody is listed.
    Unknown,
}

impl ConnectionsInUse {
    fn share(&self) -> Share {
        let (largest, allowed) = (self.largest.connections.get(), self.allowed.get());
        let more_than_half = |connections: u64| connections.saturating_mul(2) > allowed;
        if more_than_half(largest) {
            Share::StoodOut
        } else if more_than_half(largest.saturating_add(allowed.saturating_sub(self.placed.get()))) {
            Share::Unknown
        } else {
            Share::Even
        }
    }

    fn details(&self, from: &str) -> Vec<Message> {
        let digits = |count: Counter| MessageValue::Digits(count.to_string());
        let mut said = vec![message!(
            "incident.mysql.connection_refusals.in_use",
            open = digits(self.open),
            allowed = digits(self.allowed),
            at = MessageValue::Timestamp(self.at.clone())
        )];
        // The number is that of its whole life. It tells of these refusals only if it's from the time between the reads.
        let most = self.most.as_ref().filter(|most| most.open > self.open && is_since(&most.at, from));
        said.extend(most.map(|most| {
            message!(
                "incident.mysql.connection_refusals.most",
                open = digits(most.open),
                at = MessageValue::Timestamp(most.at.clone())
            )
        }));
        said.push(self.largest.message());
        said.extend(match self.share() {
            Share::StoodOut => None,
            Share::Even => Some(message!("incident.mysql.connection_refusals.even")),
            Share::Unknown => Some(message!("incident.mysql.connection_refusals.unknown_share")),
        });
        said.extend(match self.applications {
            ApplicationNames::Shown => None,
            ApplicationNames::SwitchedOff => Some(message!("incident.mysql.connection_refusals.names_off")),
            ApplicationNames::NotAllowed => Some(message!("incident.mysql.connection_refusals.names_refused")),
        });
        said.push(message!("incident.mysql.connection_refusals.before"));
        said
    }

    fn listed(&self, name: &ClientName) -> PartName {
        PartName::new(&**name).listed(&self.at, self.reference.clone())
    }
}

impl ConnectionClient {
    fn message(&self) -> Message {
        let count = MessageValue::Digits(self.connections.to_string());
        let Some(login) = self.login.as_ref().map(|login| login.to_string()) else {
            return message!("incident.mysql.connection_refusals.unfinished", count = count);
        };
        let host = self.host.as_ref().map(|host| host.to_string()).unwrap_or_else(|| "localhost".into());
        let of_host = MessageValue::Digits(self.of_host.to_string());
        match &self.application {
            Some(application) => message!(
                "incident.mysql.connection_refusals.largest",
                application = application.to_string(),
                login = login,
                count = count,
                of_host = of_host,
                host = host
            ),
            None => message!(
                "incident.mysql.connection_refusals.largest_login",
                login = login,
                count = count,
                of_host = of_host,
                host = host
            ),
        }
    }
}

impl ConnectionClients {
    /// `from` is when the counter was read before.
    pub fn details(&self, from: &str) -> Vec<Message> {
        let (said, gap) = match self {
            Self::Seen { in_use, gap } => (in_use.details(from), gap),
            Self::Unseen { gap } => (vec![message!("incident.mysql.connection_refusals.unseen")], gap),
        };
        said.into_iter().chain(gap.as_deref().and_then(why)).collect()
    }

    fn in_use(&self) -> Option<&ConnectionsInUse> {
        if let Self::Seen { in_use, .. } = self { Some(in_use) } else { None }
    }

    fn stood_out(&self) -> Option<&ConnectionsInUse> {
        self.in_use().filter(|in_use| in_use.share() == Share::StoodOut)
    }

    /// The application that had more than half of the connections.
    pub fn application(&self) -> Option<PartName> {
        let in_use = self.stood_out()?;
        in_use.largest.application.as_ref().map(|name| in_use.listed(name))
    }

    /// The same for a login whose application nobody knows.
    pub fn login(&self) -> Option<PartName> {
        let in_use = self.stood_out().filter(|in_use| in_use.largest.application.is_none())?;
        in_use.largest.login.as_ref().map(|name| in_use.listed(name))
    }

    /// The setting, unless a client stood out. Then it's that client that has to change.
    pub fn limit(&self) -> Option<PartName> {
        if self.application().or_else(|| self.login()).is_some() {
            return None;
        }
        let limit = PartName::new(LIMIT);
        Some(match self.in_use() {
            Some(in_use) => limit.at(in_use.allowed.to_string()),
            None => limit,
        })
    }
}

/// Why this source has no rows, or what it lacks.
pub(crate) fn why(coverage: &StateSourceCoverage) -> Option<Message> {
    let unread = |_| message!("incident.mysql.source_unread", source = MessageValue::name(&coverage.source));
    coverage.failure_message(unread).or_else(|| coverage.missing_rows_message())
}

/// The server gives whole seconds, so the moment can be up to a second later than it says.
fn is_since(moment: &str, from: &str) -> bool {
    let read = |at| parse_utc_instant(at).ok();
    read(moment).zip(read(from)).is_some_and(|(moment, from)| moment.timestamp() >= from.timestamp())
}

/// The clients of one capture.
#[derive(Clone, Debug, Default)]
pub(crate) struct ClientRows {
    largest: Option<ConnectionsInUse>,
    clients: usize,
    connections: u64,
}

impl ClientRows {
    pub(crate) fn record(&mut self, at: &str, set: &NativeCounterSet, reference: &DiagnosticEvidenceRef) -> Result<()> {
        let count = |name| {
            let sample = set.counters.iter().find(|sample| sample.key == name && sample.native_object == SOURCE);
            sample.and_then(|sample| sample.value.integer()).map(Counter::new).ok_or_else(crate::invalid)
        };
        let named = |name| set.properties.get(name).map(ClientName::from);
        let applications = match set.properties.get("names").map(String::as_str) {
            Some("shown") => ApplicationNames::Shown,
            Some("switched-off") => ApplicationNames::SwitchedOff,
            Some("not-allowed") => ApplicationNames::NotAllowed,
            _ => return Err(culprit_model::locate_error!(crate::invalid())),
        };
        let most = match set.properties.get("most_open_at") {
            Some(at) => Some(MostConnections { open: count("most_open")?, at: at.clone() }),
            None => None,
        };
        let client = ConnectionClient {
            login: named("login"),
            application: named("application"),
            connections: count("connections")?,
            host: named("busiest_host"),
            of_host: count("of_busiest_host")?,
        };
        self.clients += 1;
        self.connections = self.connections.saturating_add(client.connections.get());
        if self.largest.as_ref().is_none_or(|known| known.largest.connections < client.connections) {
            self.largest = Some(ConnectionsInUse {
                at: at.into(),
                allowed: count("allowed")?,
                open: count("open_now")?,
                most,
                applications,
                largest: client,
                placed: Counter::new(0),
                reference: reference.clone(),
            });
        }
        Ok(())
    }

    /// `coverage` is what the read says about this source.
    pub(crate) fn finish(self, coverage: Option<&StateSourceCoverage>) -> ConnectionClients {
        let gap = coverage.filter(|coverage| why(coverage).is_some()).cloned().map(Box::new);
        let Some(mut in_use) = self.largest else { return ConnectionClients::Unseen { gap } };
        // Whoever isn't in a full list has no more connections than the last one that is.
        let is_full = self.clients >= MOST_CLIENTS;
        let placed = if is_full { self.connections.max(in_use.open.get()) } else { self.connections };
        in_use.placed = Counter::new(placed);
        ConnectionClients::Seen { in_use: Box::new(in_use), gap }
    }
}

#[cfg(test)]
pub(crate) mod tests;
