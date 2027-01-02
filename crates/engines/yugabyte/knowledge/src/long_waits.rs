//! Requests that waited long, from the samples that each node keeps of its sessions and of the calls to its storage.
//!
//! A session's own samples only say that it waits for the storage. That looks the same for a slow disk, for a row that
//! another transaction holds, and for healthy work: a scan of a large table, or a function that changes a row for each
//! row of an `INSERT`, which showed the same wait for 49 seconds without a break. The calls make the difference: each
//! one has a number, and its samples say what it waits for.
use crate::{docdb::NodeId, reads::native::operational::WINDOW_MINUTES, row::Columns};
use culprit_model::{
    MeasurementScope, NativeIdentity, ObservationBounds, Result, UtcInstant,
    i18n::{Message, MessageValue},
    message,
    native_counters::NativeCounterSet,
};
use culprit_protocol::{CollectionTarget, NativeRow, SourcePartition};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

mod incidents;
#[cfg(test)]
mod tests;

pub use incidents::{HeldRows, SlowStorage};

pub const LONG_WAITS_SOURCE: &str = "long-request-waits";
/// On a healthy node a call waits for less than a second, whatever its statement does. Only a sample of a call every second
/// was measured, so the calls between two samples are at most as long as that.
pub(crate) const LONG_CALL_SECONDS: u32 = 5;
/// The server ends the wait for a row after 30 seconds and begins it anew, with another call. So a request's calls are added
/// up, and a short rest counts too.
pub(crate) const LONG_ROW_WAIT_SECONDS: u32 = 1;

/// So long a node isn't asked after it gave no answer twice in a row. A question to one that hangs costs about three seconds.
/// A read comes every five minutes, so this leaves out the next one and not the one after it: the node can also just have
/// been busy, and then it has to speak again while the trouble goes on.
pub(crate) const RESTS: chrono::TimeDelta = chrono::TimeDelta::minutes(9);

/// How the server names a call that waits until its changes are stored: on the disk and on the other copies, or until the
/// changes before it are. `OnCpu_Passive` isn't here, because a call that waits for a free thread shows it too. Neither is
/// the reading of blocks: a scan of very many blocks looks the same as one slow block.
pub(crate) const SLOW_STORAGE: [&str; 4] =
    ["Raft_WaitingForReplication", "Raft_WaitingForPipelinedReplication", "Raft_ApplyingEdits", "MVCC_WaitForSafeTime"];
/// How the server names a call that waits for a row of another transaction.
pub(crate) const HELD_ROW: &str = "ConflictResolution_WaitOnConflictingTxns";

/// What a session was doing while it waited.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum YsqlStorageOperation {
    Read,
    /// The change of a single row. It has no transaction.
    Write,
    /// The session has collected its changes, and waits until the storage has them all.
    /// <https://github.com/yugabyte/yugabyte-db/blob/2026.1/src/yb/yql/pggate/pg_flush_future.cc>
    Flush,
}

impl YsqlStorageOperation {
    pub(crate) const ALL: [Self; 3] = [Self::Read, Self::Write, Self::Flush];

    fn from_event(event: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|operation| operation.event() == event)
    }

    pub(crate) fn event(self) -> &'static str {
        match self {
            Self::Read => "TableRead",
            Self::Write => "TableWrite",
            Self::Flush => "StorageFlush",
        }
    }
}

/// What the samples of one request show for a while, without anything else between the first of them and the last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shown {
    /// The session did this. Nothing says yet why it took so long.
    Session(YsqlStorageOperation),
    /// One call waited for the storage of its node.
    SlowStorage,
    /// One call waited for a row.
    HeldRow,
}

/// One line of what a node, or all of them, sampled.
#[derive(Clone, Debug, PartialEq)]
pub struct Sampled {
    /// Who took these samples.
    node: NodeId,
    /// Where the session of the request is.
    session_on: NodeId,
    request: String,
    query: String,
    shown: Shown,
    process: Option<u32>,
    first: UtcInstant,
    last: UtcInstant,
}

pub(crate) const SHOWS_STORAGE: &str = "slow-disk";
pub(crate) const SHOWS_ROW: &str = "held-row";

impl Sampled {
    pub fn decode(row: &impl NativeRow) -> Result<Self> {
        let cols = Columns(row);
        let shown = match cols.text("shown")? {
            SHOWS_STORAGE => Shown::SlowStorage,
            SHOWS_ROW => Shown::HeldRow,
            event => Shown::Session(YsqlStorageOperation::from_event(event).ok_or_else(crate::row::invalid)?),
        };
        Ok(Self {
            node: NodeId::parse(cols.text("node")?)?,
            session_on: NodeId::parse(cols.text("session_on")?)?,
            request: cols.text("request")?.to_owned(),
            query: cols.text("query")?.to_owned(),
            shown,
            process: cols.parsed("process")?,
            first: UtcInstant::parse(cols.text("first")?)?,
            last: UtcInstant::parse(cols.text("last")?)?,
        })
    }

    fn span(&self) -> (f64, f64) {
        (self.first.epoch_seconds(), self.last.epoch_seconds())
    }
}

/// Why nobody knows what a request waited for whose calls went to other nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAsked {
    /// This release has no view of all nodes' samples.
    NoView,
    NotAllowed,
    /// There was no time for all of them, or no room for what they said.
    NoAnswer,
    /// All of them answered but the silent ones, and saw no long call of the request.
    OnlySilent,
}

impl NotAsked {
    const ALL: [Self; 4] = [Self::NoView, Self::NotAllowed, Self::NoAnswer, Self::OnlySilent];

    /// Whether the next read can know more. An incident that needs such an answer may not end without one.
    pub(crate) fn is_for_now(self) -> bool {
        match self {
            Self::NoView | Self::NotAllowed => false,
            Self::NoAnswer | Self::OnlySilent => true,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::NoView => "no-view",
            Self::NotAllowed => "not-allowed",
            Self::NoAnswer => "no-answer",
            Self::OnlySilent => "only-silent-nodes",
        }
    }
}

/// More silent nodes than this are no list that anybody reads. Then the answer isn't complete.
pub(crate) const MOST_SILENT: usize = 5;

/// A node that gave no answer when it was last asked. It can hang, have no SQL or just be busy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SilentNode {
    pub node: String,
    pub asked: String,
    /// The time that it had to say why requests waited. `None` if it didn't even say how busy it is. Then nobody asked more.
    pub within_ms: Option<u64>,
}

impl SilentNode {
    fn parse(text: &str) -> Option<Self> {
        let mut words = text.split(' ').map(str::to_owned);
        let (node, asked) = (words.next()?, words.next()?);
        let within_ms = words.next().map(|ms| ms.parse().ok()).map_or(Some(None), |ms: Option<u64>| ms.map(Some))?;
        words.next().is_none().then_some(Self { node, asked, within_ms })
    }

    fn text(&self) -> String {
        let within = self.within_ms.map(|ms| format!(" {ms}")).unwrap_or_default();
        format!("{} {}{within}", self.node, self.asked)
    }

    /// Nobody can say that before it has happened, and after its rest the node is asked again.
    fn is_valid(&self, here: &str, until: &str) -> bool {
        let parse = culprit_model::wire_leaves::parse_utc_instant;
        crate::statements::node_member(&self.node).is_some()
            && self.node != here
            && self.within_ms != Some(0)
            && matches!((parse(&self.asked), parse(until)), (Ok(asked), Ok(until)) if asked <= until && until - asked < RESTS)
    }

    fn words(&self) -> Message {
        let (node, asked) = (&self.node, &self.asked);
        match self.within_ms {
            Some(ms) => {
                let within = culprit_model::format::duration(ms as f64);
                message!("incident.ysql.wait.silent", node = node, asked = asked, within = within)
            }
            None => message!("incident.ysql.wait.silent_about_itself", node = node, asked = asked),
        }
    }
}

/// The cluster has more nodes than anybody reads names of, so the others are only counted.
const MOST_UNASKED: usize = 20;

/// There was no time left to ask these nodes, so nobody knows whether they saw the reason. In the order of their names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unasked {
    nodes: Vec<String>,
    more: usize,
}

impl Unasked {
    pub fn of(nodes: &BTreeSet<NodeId>) -> Self {
        let named = nodes.iter().take(MOST_UNASKED).map(|node| node.as_str().to_owned()).collect();
        Self { nodes: named, more: nodes.len().saturating_sub(MOST_UNASKED) }
    }

    fn parse(text: &str) -> Option<Self> {
        let (nodes, more) = match text.split_once(" +") {
            Some((nodes, more)) => (nodes, more.parse().ok()?),
            None => (text, 0),
        };
        Some(Self { nodes: nodes.split(',').map(str::to_owned).collect(), more })
    }

    fn text(&self) -> Option<String> {
        let more = if self.more > 0 { format!(" +{}", self.more) } else { String::new() };
        (!self.nodes.is_empty()).then(|| self.nodes.join(",") + &more)
    }

    /// Nobody asks this node, and one that gave no answer was asked.
    fn is_valid(&self, wait: &LongWait) -> bool {
        let lacks_an_answer = matches!(wait.waited_for, WaitedFor::Unknown { why: NotAsked::NoAnswer, .. });
        let is_silent = |node: &str| wait.silent.iter().any(|silent| silent.node == node);
        let is_other =
            |node: &String| crate::statements::node_member(node).is_some() && *node != wait.node && !is_silent(node);
        let fills_up = if self.more > 0 { self.nodes.len() == MOST_UNASKED } else { self.nodes.len() <= MOST_UNASKED };
        fills_up
            && (lacks_an_answer || self.nodes.is_empty())
            && self.nodes.is_sorted_by(|one, other| one < other)
            && self.nodes.iter().all(is_other)
    }

    fn words(&self) -> Option<Message> {
        let nodes = self.nodes.join(", ");
        match self.more {
            _ if self.nodes.is_empty() => None,
            0 => Some(message!("incident.ysql.wait.unasked", nodes = nodes)),
            more => {
                let count = MessageValue::Count((self.nodes.len() + more) as f64);
                Some(message!("incident.ysql.wait.unasked_many", count = count, nodes = nodes))
            }
        }
    }
}

/// What the samples of the other nodes say about the requests whose calls this node didn't see.
#[derive(Default)]
pub struct OtherNodes {
    pub seen: Vec<Sampled>,
    /// Why not all of them were asked, or not all of them answered.
    pub why_not_all: Option<NotAsked>,
    /// In the order of their names, and at most [`MOST_SILENT`].
    pub silent: Vec<SilentNode>,
    pub unasked: Unasked,
}

impl OtherNodes {
    pub const fn not_asked(why: NotAsked) -> Self {
        let unasked = Unasked { nodes: vec![], more: 0 };
        Self { seen: vec![], why_not_all: Some(why), silent: vec![], unasked }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaitedFor {
    /// The storage of this node was slow. `slow_ms` is the time in which at least one call waited long for it, whichever
    /// request it was for.
    Storage { node: String, slow_ms: u64 },
    /// Rows that another transaction held.
    Row { waited_ms: u64 },
    /// The session waited, and nobody saw its calls. It can be one or the other, and a healthy scan looks the same.
    Unknown {
        why: NotAsked,
        /// The time in which it showed its operation and nothing else.
        waited_ms: u64,
        /// The storage of this node was slow at that time.
        slow_node: Option<String>,
    },
}

/// A request that waited long. The node is the one that was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LongWait {
    pub node: String,
    pub database_oid: u32,
    pub query_id: String,
    pub request_id: String,
    /// Where its session is, if that's another node.
    pub session_on: Option<String>,
    /// What its session showed the longest, all times together. `None` if that is on another node.
    pub operation: Option<YsqlStorageOperation>,
    /// `None` if the server didn't say it, or if several processes ran the request.
    pub process: Option<u32>,
    pub first: String,
    pub last: String,
    pub waited_for: WaitedFor,
    /// The other nodes that could have seen its calls and gave no answer. That says nothing about their storage.
    pub silent: Vec<SilentNode>,
    /// Only if nobody knows the reason. Then these could have seen it too.
    pub unasked: Unasked,
}

/// Whether a call in these samples says what the request waited for.
fn is_explained(here: &[Sampled], request: &str) -> bool {
    here.iter().any(|row| row.request == request && !matches!(row.shown, Shown::Session(_)))
}

/// The requests of this node's sessions that no long call explains, the longest first.
pub fn unexplained<'a>(node: &NodeId, here: &'a [Sampled]) -> Vec<&'a str> {
    let explained = |request: &str| is_explained(here, request);
    let mut requests: Vec<&str> = Vec::new();
    for row in here.iter().filter(|row| row.session_on == *node) {
        if !explained(&row.request) && !requests.contains(&row.request.as_str()) {
            requests.push(&row.request);
        }
    }
    requests
}

/// The seconds that at least one of these covers.
fn covered(mut spans: Vec<(f64, f64)>) -> f64 {
    spans.sort_by(|one, other| one.0.total_cmp(&other.0));
    let (mut seconds, mut until) = (0.0, f64::NEG_INFINITY);
    for (from, to) in spans {
        seconds += (to - from.max(until)).max(0.0);
        until = until.max(to);
    }
    seconds
}

fn milliseconds(seconds: f64) -> u64 {
    (seconds * 1_000.0).round() as u64
}

/// Every request that waited long, the longest first, with the reason if a call shows it.
pub fn long_waits(node: &NodeId, database_oid: u32, here: Vec<Sampled>, others: OtherNodes) -> Vec<LongWait> {
    let OtherNodes { seen: elsewhere, why_not_all: why, silent, unasked } = others;
    // Nobody asked the others about a request that this node explains by itself.
    let asked: BTreeSet<String> = unexplained(node, &here).into_iter().map(str::to_owned).collect();
    // The node of its session tells of a wait for a row. Otherwise each of the two nodes would tell of it.
    let is_ours = |row: &Sampled| row.shown != Shown::HeldRow || row.session_on == *node;
    let mut slow = BTreeMap::<String, Vec<(f64, f64)>>::new();
    let mut requests = BTreeMap::<String, Vec<Sampled>>::new();
    for row in here.into_iter().chain(elsewhere).filter(is_ours) {
        if row.shown == Shown::SlowStorage {
            slow.entry(row.node.as_str().to_owned()).or_default().push(row.span());
        }
        requests.entry(row.request.clone()).or_default().push(row);
    }
    let slow: BTreeMap<String, u64> =
        slow.into_iter().map(|(node, spans)| (node, milliseconds(covered(spans)))).collect();
    let slowest = slow.iter().max_by_key(|(_, slow_ms)| **slow_ms).map(|(node, _)| node.clone());
    let mut waits: Vec<_> = requests
        .into_values()
        .filter_map(|rows| {
            let of = |shown: Shown| rows.iter().filter(move |row| row.shown == shown);
            let on = |shown: Shown| covered(of(shown).map(Sampled::span).collect());
            let (on_storage, on_rows) = (on(Shown::SlowStorage), on(Shown::HeldRow));
            let (operation, in_session) = YsqlStorageOperation::ALL
                .map(|operation| (Some(operation), on(Shown::Session(operation))))
                .into_iter()
                .filter(|(_, seconds)| *seconds > 0.0)
                .max_by(|one, other| one.1.total_cmp(&other.1))
                .unwrap_or((None, 0.0));
            let waited_for = if on_rows > on_storage {
                WaitedFor::Row { waited_ms: milliseconds(on_rows) }
            } else if let Some(call) = of(Shown::SlowStorage).max_by_key(|row| slow.get(row.node.as_str())) {
                let node = call.node.as_str().to_owned();
                WaitedFor::Storage { slow_ms: slow[&node], node }
            } else {
                // All nodes were asked, and none saw a long call: the request worked all the time.
                WaitedFor::Unknown { why: why?, waited_ms: milliseconds(in_session), slow_node: slowest.clone() }
            };
            let silent = if asked.contains(&rows[0].request) { silent.clone() } else { vec![] };
            let is_open = matches!(waited_for, WaitedFor::Unknown { .. });
            let unasked = if is_open { unasked.clone() } else { Unasked::default() };
            Some(LongWait { silent, unasked, ..long_wait(node, database_oid, &rows, operation, waited_for) })
        })
        .collect();
    waits.sort_by_key(|wait| std::cmp::Reverse(wait.lasts()));
    waits
}

fn long_wait(
    node: &NodeId,
    database_oid: u32,
    rows: &[Sampled],
    operation: Option<YsqlStorageOperation>,
    waited_for: WaitedFor,
) -> LongWait {
    let any = &rows[0];
    let session = rows.iter().filter(|row| matches!(row.shown, Shown::Session(_)));
    let process = session.map(|row| row.process).reduce(|one, other| one.filter(|_| one == other)).flatten();
    LongWait {
        node: node.as_str().to_owned(),
        database_oid,
        query_id: any.query.clone(),
        request_id: any.request.clone(),
        session_on: Some(&any.session_on).filter(|on| *on != node).map(|on| on.as_str().to_owned()),
        operation,
        process,
        first: rows.iter().map(|row| &row.first).min().unwrap_or(&any.first).as_str().to_owned(),
        last: rows.iter().map(|row| &row.last).max().unwrap_or(&any.last).as_str().to_owned(),
        waited_for,
        silent: vec![],
        unasked: Unasked::default(),
    }
}

const KIND: &str = "observation-kind";
const LONG_WAIT: &str = "long-request-wait";
const FROM: &str = "requested-start";
const UNTIL: &str = "requested-end";
const FIRST: &str = "first-sample";
const LAST: &str = "last-sample";
const SESSION_ON: &str = "session-node";
const OPERATION: &str = "storage-event";
const PROCESS: &str = "process";
const WAITED_FOR: &str = "waited-for";
const SLOW_NODE: &str = "slow-node";
const SLOW_MS: &str = "slow-ms";
const WAITED_MS: &str = "waited-ms";
const NOT_KNOWN: &str = "not-known-because";
const SILENT: &str = "silent-nodes";
const UNASKED: &str = "unasked-nodes";

impl LongWait {
    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new(&self.request_id)
            .qualified("node", &self.node)
            .qualified("database_oid", self.database_oid.to_string())
            .qualified("query-id", &self.query_id)
    }

    fn is_valid(&self) -> bool {
        let is_node = |node: &str| crate::statements::node_member(node).is_some();
        is_node(&self.node)
            && self.session_on.as_deref().is_none_or(|on| is_node(on) && on != self.node)
            && self.database_oid > 0
            && self.query_id.parse::<i64>().is_ok_and(|n| !(0..=12).contains(&n) && n.to_string() == self.query_id)
            && culprit_model::identity::native_guid(&self.request_id)
            && self.request_id.bytes().all(|b| !b.is_ascii_uppercase())
            && self.request_id.bytes().any(|b| !matches!(b, b'-' | b'0'))
            && match &self.waited_for {
                WaitedFor::Storage { node, slow_ms } => is_node(node) && *slow_ms > 0,
                WaitedFor::Row { waited_ms } => *waited_ms > 0 && self.session_on.is_none(),
                WaitedFor::Unknown { waited_ms, slow_node, .. } => {
                    *waited_ms > 0 && self.operation.is_some() && slow_node.as_deref().is_none_or(is_node)
                }
            }
    }

    /// From its first sample to its last one.
    fn lasts(&self) -> Option<Duration> {
        let [first, last] = [&self.first, &self.last].map(|at| culprit_model::wire_leaves::parse_utc_instant(at).ok());
        (last? - first?).to_std().ok()
    }

    /// The row that a capture keeps. `from` and `until` are the time that the read asked for.
    pub fn counters(&self, from: &str, until: &str) -> Option<NativeCounterSet> {
        let are_silent = self.silent.len() <= MOST_SILENT
            && self.silent.is_sorted_by(|one, other| one.node < other.node)
            && self.silent.iter().all(|one| one.is_valid(&self.node, until));
        if !self.is_valid() || !are_silent || !self.unasked.is_valid(self) || !self.in_window(from, until) {
            return None;
        }
        let mut properties: BTreeMap<String, String> =
            [(KIND, LONG_WAIT), (FROM, from), (UNTIL, until), (FIRST, &self.first), (LAST, &self.last)]
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .into();
        let mut keep = |name: &str, value: Option<String>| {
            properties.extend(value.map(|value| (name.to_owned(), value)));
        };
        keep(SESSION_ON, self.session_on.clone());
        keep(OPERATION, self.operation.map(|operation| operation.event().to_owned()));
        keep(PROCESS, self.process.map(|process| process.to_string()));
        match &self.waited_for {
            WaitedFor::Storage { node, slow_ms } => {
                keep(WAITED_FOR, Some(SHOWS_STORAGE.into()));
                keep(SLOW_NODE, Some(node.clone()));
                keep(SLOW_MS, Some(slow_ms.to_string()));
            }
            WaitedFor::Row { waited_ms } => {
                keep(WAITED_FOR, Some(SHOWS_ROW.into()));
                keep(WAITED_MS, Some(waited_ms.to_string()));
            }
            WaitedFor::Unknown { why, waited_ms, slow_node } => {
                keep(NOT_KNOWN, Some(why.name().into()));
                keep(WAITED_MS, Some(waited_ms.to_string()));
                keep(SLOW_NODE, slow_node.clone());
            }
        }
        let silent: Vec<_> = self.silent.iter().map(SilentNode::text).collect();
        keep(SILENT, Some(silent.join(",")).filter(|nodes| !nodes.is_empty()));
        keep(UNASKED, self.unasked.text());
        let point = NativeCounterSet {
            identity: self.identity(),
            scope: MeasurementScope::Node,
            counters: vec![],
            ratios: vec![],
            ratio_gaps: vec![],
            properties,
        };
        point.key().ok()?;
        Some(point)
    }

    /// The same request again from its row. The time that the read asked for ends before the read, so its end must be on the
    /// clock of the server, and the samples belong into it.
    pub fn from_counters(
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
        clock: ObservationBounds,
        point: &NativeCounterSet,
    ) -> Option<Self> {
        let node = crate::evidence::ysql_operational_node(source)?;
        let fields = &point.properties;
        let qualifiers = &point.identity.qualifiers;
        if target.engine() != culprit_yugabyte_portable::ID
            || target.database().is_none()
            || *partition != SourcePartition::Target
        {
            return None;
        }
        let number = |name: &str| fields.get(name)?.parse().ok();
        let waited_for = match fields.get(WAITED_FOR).map(String::as_str) {
            Some(SHOWS_STORAGE) => {
                WaitedFor::Storage { node: fields.get(SLOW_NODE)?.clone(), slow_ms: number(SLOW_MS)? }
            }
            Some(SHOWS_ROW) => WaitedFor::Row { waited_ms: number(WAITED_MS)? },
            Some(_) => return None,
            None => {
                let said = fields.get(NOT_KNOWN)?;
                WaitedFor::Unknown {
                    why: NotAsked::ALL.into_iter().find(|why| why.name() == said)?,
                    waited_ms: number(WAITED_MS)?,
                    slow_node: fields.get(SLOW_NODE).cloned(),
                }
            }
        };
        let silent =
            fields.get(SILENT).map(|nodes| nodes.split(',').map(SilentNode::parse).collect::<Option<Vec<_>>>());
        let wait = Self {
            silent: silent.unwrap_or_else(|| Some(vec![]))?,
            unasked: fields.get(UNASKED).map_or_else(|| Some(Unasked::default()), |nodes| Unasked::parse(nodes))?,
            node: node.into(),
            database_oid: qualifiers.get("database_oid")?.parse().ok()?,
            query_id: qualifiers.get("query-id")?.clone(),
            request_id: point.identity.id.clone(),
            session_on: fields.get(SESSION_ON).cloned(),
            operation: fields.get(OPERATION).and_then(|event| YsqlStorageOperation::from_event(event)),
            process: fields.get(PROCESS).map(|process| process.parse()).transpose().ok()?,
            first: fields.get(FIRST)?.clone(),
            last: fields.get(LAST)?.clone(),
            waited_for,
        };
        let (from, until) = (fields.get(FROM)?, fields.get(UNTIL)?);
        // Whatever else the row says isn't from this rule, such as another node than the one that was asked.
        (clock.contains(until) && wait.counters(from, until)?.eq(point)).then_some(wait)
    }

    fn in_window(&self, from: &str, until: &str) -> bool {
        let parse = culprit_model::wire_leaves::parse_utc_instant;
        let most = chrono::Duration::minutes(WINDOW_MINUTES.into());
        matches!((parse(from), parse(until), parse(&self.first), parse(&self.last)),
            (Ok(from), Ok(until), Ok(first), Ok(last)) if from <= first && first < last && last < until && until - from <= most)
    }

    /// What was seen of this request, and why nobody can say more.
    pub fn explanation(&self) -> Message {
        // A bare number would be hidden like a value of a statement.
        let (query, request) = (MessageValue::name(&self.query_id), &self.request_id);
        let seen = message!(
            "incident.ysql.wait.request",
            request = request,
            query = query,
            first = &self.first,
            last = &self.last
        );
        let window = WINDOW_MINUTES * 60;
        let time = |milliseconds: &u64| culprit_model::format::duration(*milliseconds as f64);
        let mut said = match &self.waited_for {
            WaitedFor::Storage { node, slow_ms } => vec![
                message!(
                    "incident.ysql.storage.slow",
                    node = node,
                    slow = MessageValue::Count((slow_ms / 1_000) as f64),
                    window = MessageValue::Count(window.into()),
                    least = MessageValue::Count(LONG_CALL_SECONDS.into())
                ),
                seen,
            ],
            WaitedFor::Row { waited_ms } => vec![seen, message!("incident.ysql.row.held", waited = time(waited_ms))],
            WaitedFor::Unknown { why, .. } => vec![
                seen,
                message!("incident.ysql.wait.unknown"),
                match why {
                    NotAsked::NoView => message!("incident.ysql.wait.no_view"),
                    NotAsked::NotAllowed => message!("incident.ysql.wait.not_allowed"),
                    NotAsked::NoAnswer => message!("incident.ysql.wait.no_answer"),
                    NotAsked::OnlySilent => message!("incident.ysql.wait.only_silent"),
                },
            ],
        };
        said.extend(self.silent.iter().map(SilentNode::words));
        said.extend(self.unasked.words());
        said.extend(self.session_on.as_ref().map(|on| message!("incident.ysql.wait.session_on", node = on)));
        Message::paragraph(said)
    }
}
