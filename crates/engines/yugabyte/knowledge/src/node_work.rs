//! Who worked on a node while something went wrong there: whose calls its storage had, and whose sessions had its memory.
//!
//! Each node samples itself. A sample names the statement, the login, the database, the session and the address of its
//! client. What the application is called stands only in the list of sessions, so nobody knows it once the session is gone.
use crate::{
    docdb::NodeId,
    evidence::YsqlTerminationObservation,
    long_waits::LongWait,
    row::{Columns, invalid},
    statements::{counter_member, node_member},
};
use chrono::TimeDelta;
use culprit_model::{
    ClientName, Counter, GrammarProfile, MeasurementScope, NativeQueryIdentity, ObservationBounds, Result,
    ids::valid_evidence_key,
    locate_error,
    plan::{ActivityClient, DefinitionPayload, digest},
    wire_leaves::parse_utc_instant,
};
use culprit_protocol::{
    DefinitionContentKind, DefinitionFields, NativeReadContext, NativeRow, SourcePartition,
    declared_reads::{NestedTexts, ReadRow, Shared, Texts},
};
use culprit_yugabyte_portable::reports::TerminationReason;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod answer;
mod sql;
#[cfg(test)]
pub(crate) mod tests;

pub use answer::NodeWorkAnswer;
pub use sql::{AskedAt, OTHERS_WITH_NAMES, busiest_others, query};

pub const NODE_WORK_SOURCE: &str = "ysql-node-work";
/// Whoever did less than the sixteenth isn't what kept the node busy.
pub const MAX_NODE_WORK: usize = 16;
/// The samples of a busy node are many, and the last minute shows who works there as well as an hour.
const MOST_SECONDS: i64 = 60;
/// A process is sampled only while it works. Whatever took the memory was at work shortly before.
const SECONDS_BEFORE_THE_END: i64 = 30;

/// What went wrong on the node.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum NodeTrouble {
    /// This request waited for its storage.
    SlowStorage { request_id: String },
    /// One of its processes was killed. The node doesn't always say which query it ran.
    KilledProcess { query_id: Option<String> },
}

impl NodeTrouble {
    /// Whether another node can say who worked there. Only the node itself knows what it killed.
    pub fn is_seen_by_all_nodes(&self) -> bool {
        matches!(self, Self::SlowStorage { .. })
    }
}

/// Which node it is about, and which minutes. It is asked itself if it is the one that Culprit reads, and otherwise through
/// that one.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct NodeWorkRequest {
    pub node: String,
    pub from: String,
    pub until: String,
    pub trouble: NodeTrouble,
}

impl NodeWorkRequest {
    pub fn of_wait(wait: &LongWait) -> Option<Self> {
        let node = wait.slow_node()?.to_owned();
        let trouble = NodeTrouble::SlowStorage { request_id: wait.request_id.clone() };
        let from = parse_utc_instant(&wait.first).ok()?;
        let earliest = parse_utc_instant(&wait.last).ok()? - TimeDelta::seconds(MOST_SECONDS);
        let from = if from < earliest { written(earliest) } else { wait.first.clone() };
        Self { node, from, until: wait.last.clone(), trouble }.checked()
    }

    /// The system kills a process when the memory runs out. One that crashed had its own fault.
    pub fn of_end(ended: &YsqlTerminationObservation) -> Option<Self> {
        if ended.reason != TerminationReason::Sigkill {
            return None;
        }
        let from = parse_utc_instant(&ended.ended_at).ok()? - TimeDelta::seconds(SECONDS_BEFORE_THE_END);
        Self {
            node: ended.node.clone(),
            from: written(from),
            until: ended.ended_at.clone(),
            trouble: NodeTrouble::KilledProcess { query_id: ended.query_id.clone() },
        }
        .checked()
    }

    fn checked(self) -> Option<Self> {
        self.is_valid().then_some(self)
    }

    pub fn is_valid(&self) -> bool {
        node_member(&self.node).is_some()
            && ObservationBounds::new(&self.from, &self.until).is_some_and(|time| time.has_positive_duration())
            && match &self.trouble {
                NodeTrouble::SlowStorage { request_id } => culprit_model::identity::native_guid(request_id),
                NodeTrouble::KilledProcess { query_id } => query_id.as_deref().is_none_or(valid_evidence_key),
            }
    }

    fn seconds(&self) -> f64 {
        let at = |text: &str| culprit_model::format::epoch_seconds(text).unwrap_or_default();
        at(&self.until) - at(&self.from)
    }

    /// The start and the end of the time, the node, and the request or the query that had the trouble.
    pub fn parameters(&self) -> Result<Vec<String>> {
        let at = |text: &str| {
            culprit_model::format::epoch_seconds(text).map(|at| at.to_string()).ok_or_else(|| locate_error!(invalid()))
        };
        let whose = match &self.trouble {
            NodeTrouble::SlowStorage { request_id } => Some(request_id),
            NodeTrouble::KilledProcess { query_id } => query_id.as_ref(),
        };
        Ok(vec![at(&self.from)?, at(&self.until)?, self.node.clone(), whose.cloned().unwrap_or_default()])
    }

    /// The rows of the statement, the most work first. One more than fit says that others worked there, too.
    pub fn answer(
        self,
        observed_at: String,
        rows: &[impl NativeRow],
        grammar: &GrammarProfile,
    ) -> Result<(NodeWork, bool)> {
        let is_whole = rows.len() <= MAX_NODE_WORK;
        let total = rows.first().map(|row| Columns(row).required("total")).transpose()?.unwrap_or_default();
        let workers = rows.iter().take(MAX_NODE_WORK).map(|row| NodeWorker::decode(row, &self.node, grammar));
        let work = NodeWork {
            workers: workers.collect::<Result<_>>()?,
            total: Counter::new(total),
            request: self,
            observed_at,
        };
        if work.is_valid() { Ok((work, is_whole)) } else { Err(locate_error!(invalid())) }
    }
}

fn written(at: chrono::DateTime<chrono::Utc>) -> String {
    at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// The sessions of one client that ran the same query. The numbers are those of all of them, and the session is the one
/// that did the most.
///
/// A parallel process has no login and no client. If nobody knows for whom it worked, it's only known by its session. The
/// clients of YCQL have neither a login nor a session.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct NodeWorker {
    pub client: ActivityClient,
    pub database: Option<String>,
    /// The database and the login, if they are known, as the statement counters of the node name them.
    pub query: NativeQueryIdentity,
    /// What the client still ran when the node was asked, also if only another of these sessions did. `None` if all of them
    /// are gone or run something else by now.
    pub statement: Option<DefinitionPayload>,
    pub session: Option<String>,
    /// `None` if the session is gone.
    pub started_at: Option<String>,
    #[ts(type = "number")]
    pub sessions: u32,
    /// Calls to the storage, or bytes of memory.
    pub amount: Counter,
    /// Whether some of these calls went to the tablets for which the request waited. `None` if nobody knows those.
    pub same_tablets: Option<bool>,
    /// It is the query whose process was killed.
    pub ended: bool,
}

impl NodeWorker {
    fn decode(row: &impl NativeRow, node: &str, grammar: &GrammarProfile) -> Result<Self> {
        let cols = Columns(row);
        let name = |column| Ok::<_, culprit_model::Error>(cols.value(column)?.filter(|name| !name.is_empty()));
        let client = |column| Ok::<_, culprit_model::Error>(name(column)?.map(ClientName::from));
        let session = match cols.required::<u32>("process")? {
            0 => None,
            process => Some(crate::activity::session_id(NodeId::parse(cols.text("session_on")?)?.as_str(), process)),
        };
        let qualifiers =
            [("database_oid", cols.text("database_oid")?), ("userid", cols.text("userid")?), ("node", node)];
        let known = qualifiers.into_iter().filter(|(_, value)| *value != "0");
        Ok(Self {
            client: ActivityClient {
                application: client("application")?,
                user: client("login")?,
                host: client("host")?,
            },
            database: name("database")?.map(str::to_owned),
            query: NativeQueryIdentity {
                query_id: cols.text("query")?.to_owned(),
                qualifiers: known.map(|(name, value)| (name.to_owned(), value.to_owned())).collect(),
            },
            statement: sql::STATEMENT.read(row, sql::MAX_STATEMENT_BYTES)?.map(|text| text.payload(grammar)),
            session,
            started_at: cols.value("started")?.map(str::to_owned),
            sessions: cols.required("sessions")?,
            amount: Counter::new(cols.required("amount")?),
            same_tablets: cols.value("same_tablets")?.map(|_| cols.flag("same_tablets")).transpose()?,
            ended: cols.flag("ended")?,
        })
    }

    /// The query as the statement counters of the node name it, if its database and its login are known.
    fn counted_query(&self) -> Option<&NativeQueryIdentity> {
        counter_member(&self.query).map(|_| &self.query)
    }

    fn is_valid(&self, request: &NodeWorkRequest) -> bool {
        let is_session = self.session.as_deref().is_none_or(|session| {
            session.split_once('/').is_some_and(|(node, process)| {
                node_member(node).is_some() && process.parse::<u32>().is_ok_and(|process| process > 0)
            })
        });
        let fits = match request.trouble {
            NodeTrouble::SlowStorage { .. } => !self.ended,
            NodeTrouble::KilledProcess { .. } => self.same_tablets.is_none(),
        };
        is_session
            && fits
            && self.client.is_valid()
            && self.database.as_deref().is_none_or(valid_evidence_key)
            && self.query.is_valid()
            && self.query.qualifiers.get("node") == Some(&request.node)
            && self.started_at.as_deref().is_none_or(|at| ObservationBounds::new(at, &request.until).is_some())
            && self.sessions > 0
            && self.amount.get() > 0
    }
}

/// Who worked on the node in this time, the most work first.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct NodeWork {
    pub request: NodeWorkRequest,
    pub observed_at: String,
    pub workers: Vec<NodeWorker>,
    /// Of everybody, also of those who aren't in the list.
    pub total: Counter,
}

impl ReadRow for NodeWork {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["workers/*/statement"],
        asked: &[],
        record: Self::record_definitions,
        mask: Self::redact,
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Node;

    fn key(&self) -> Result<String> {
        self.key()
    }

    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

impl NodeWork {
    pub fn is_valid(&self) -> bool {
        let all = self.workers.iter().try_fold(0_u64, |sum, worker| sum.checked_add(worker.amount.get()));
        self.request.is_valid()
            && ObservationBounds::new(&self.request.until, &self.observed_at).is_some()
            && self.workers.len() <= MAX_NODE_WORK
            && self.workers.iter().all(|worker| worker.is_valid(&self.request))
            && self.workers.iter().filter(|worker| worker.ended).count() <= 1
            && self.workers.is_sorted_by(|one, next| one.amount >= next.amount)
            && all.is_some_and(|all| all <= self.total.get())
    }

    /// Everybody stays named. Only what the statements of the sessions compare with, and a password in a name, go.
    fn redact(&mut self, grammar: &GrammarProfile) {
        for worker in &mut self.workers {
            worker.client.hide_secrets();
            if let Some(statement) = &mut worker.statement {
                statement.redact_for_grammar(grammar);
            }
        }
    }

    fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        for (index, worker) in self.workers.iter().enumerate() {
            if let Some(statement) = &worker.statement {
                fields.add(DefinitionContentKind::Sql, format_args!("workers/{index}/statement"), statement);
            }
        }
    }

    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(&("ysql-node-work-v1", &self.request, &self.observed_at))
            .map(|bytes| digest(&bytes))
            .map_err(|_| locate_error!(invalid()))
    }

    /// Whether this capture is the read that it says it is.
    pub fn matches_read(&self, execution: &NativeReadContext) -> bool {
        let SourcePartition::InstanceLocal { member: Some(asked), .. } = &execution.partition else { return false };
        let is_itself = node_member(&self.request.node).is_some_and(|node| node == *asked);
        self.is_valid()
            && execution.target.engine() == crate::ID
            && (is_itself || self.request.trouble.is_seen_by_all_nodes())
            && ObservationBounds::new(&execution.observed_from, &execution.observed_until)
                .is_some_and(|read| read.contains(&self.observed_at))
    }
}
