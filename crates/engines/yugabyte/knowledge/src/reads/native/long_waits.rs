//! The requests that waited long, from this node's samples, and from those of the others only if nobody here saw why.
use super::{metadata::Metadata, operational::WINDOW_MINUTES};
use crate::{
    docdb::{LongWaits, NodeId, Visibility, Window, long_waits_sql},
    family::session::{limit_statements, refused_only_this_statement},
    long_waits::{MOST_SILENT, NotAsked, OtherNodes, RESTS, Sampled, SilentNode, Unasked, long_waits, unexplained},
    probe::{may_ask_all_nodes_sql, show_all_nodes_sql},
    reads::{
        global::{self, MORE_THAN_ITS_LIMIT},
        operational::FOR_A_SOURCE,
        resources::MAX_NODES,
    },
};
use culprit_model::{
    Error, ErrorCode, Result, UtcInstant,
    coverage::{SourcePart, WhyPartial},
    native_counters::NativeCounterSet,
    t,
    wire_leaves::parse_utc_instant,
};
use culprit_protocol::{
    activity::MissingReason,
    slow_source,
    text_query::{ArrayParameter, NoticeRead, TimedQuery},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

/// How many requests the other nodes are asked about at once, the longest waits first.
const MOST_ASKED: usize = 100;
/// In a cluster with more nodes than questions, so many of them share one. The server asks them one after another anyway, and on
/// a busy cluster each needs up to 80 ms. But if one of them hangs, the answer of the others is lost with it.
const NODES_AT_ONCE: usize = 4;
/// So a read never sends more of these than it may.
const MOST_QUESTIONS: usize = 5;
/// If such a question had no answer, nobody knows which node it was. The next read asks so many of them one by one.
const MOST_IN_DOUBT: usize = NODES_AT_ONCE;
/// A node that is only busy can be late once. So the next read asks it again, and after this many in a row it rests.
const MOST_IN_A_ROW: u32 = 2;

pub struct Limits {
    pub rows: usize,
    /// Each statement has this time.
    pub time: Duration,
    /// The whole read has so much time left for questions to all nodes. If one of those hangs, they need most of it.
    pub left: Duration,
}

impl Limits {
    /// A limit of the server can only get shorter in a session.
    pub(crate) async fn shorten(&mut self, io: &mut impl TimedQuery, to: Duration) -> Result<()> {
        if to < self.time {
            limit_statements(io, to).await?;
            self.time = to;
        }
        Ok(())
    }

    pub(crate) fn spend(&mut self, time: Duration) {
        self.left = self.left.saturating_sub(time);
    }

    /// Whether there is time for a question with such a limit, even if the node hangs.
    pub(crate) fn has_room_for(&self, limit: Duration) -> bool {
        self.left >= limit + MORE_THAN_ITS_LIMIT
    }
}

/// A node gave no answer when it was asked why a request waited.
#[derive(Clone, Debug, PartialEq)]
pub struct Silence {
    pub asked: UtcInstant,
    pub within: Duration,
    /// How often in a row it was asked by itself. `0` if only a question to several nodes had no answer, and it was one of them.
    pub times: u32,
}

/// The nodes that gave no answer the last time.
pub type SilentNodes = BTreeMap<NodeId, Silence>;

/// What this node knows about the answers of the others.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Others {
    /// The next read of the same provider gets it.
    pub silent: SilentNodes,
    /// These have just not said how busy they are, so they wouldn't answer anything else either. The next read sees that anew.
    pub hang: BTreeSet<NodeId>,
    /// A question to them ran out of time.
    pub were_late: bool,
}

impl Others {
    /// Since when a node isn't asked, and how long it had for its last answer.
    fn rests(&self, node: &NodeId, now: &UtcInstant) -> Option<SilentNode> {
        let said = |asked: &UtcInstant, within_ms| {
            Some(SilentNode { node: node.as_str().to_owned(), asked: asked.as_str().to_owned(), within_ms })
        };
        if self.hang.contains(node) {
            return said(now, None);
        }
        let silence = self.silent.get(node).filter(|silence| silence.times >= MOST_IN_A_ROW)?;
        let is_over = (now.datetime() - silence.asked.datetime()).abs() >= RESTS;
        if is_over { None } else { said(&silence.asked, Some(silence.within.as_millis() as u64)) }
    }
}

/// The rows, and why they aren't all.
pub async fn read(
    io: &mut (impl NoticeRead + TimedQuery),
    meta: &Metadata,
    limits: &mut Limits,
    nodes: &mut Others,
) -> Result<(Vec<NativeCounterSet>, Option<SourcePart>)> {
    let probe = &meta.probe;
    let now = parse_utc_instant(&probe.now).map_err(|_| super::invalid())?;
    let from = now - chrono::TimeDelta::minutes(WINDOW_MINUTES.into());
    let window = Window::from_epoch_seconds(epoch(from), epoch(now))?;
    let node = NodeId::parse(&meta.node)?;
    let visibility = probe.statement_role.map_or(Visibility::AllStatistics, Visibility::OwnRole);
    let most_rows = limits.rows as u32;
    let question =
        |whose: &LongWaits<'_>| long_waits_sql(whose, visibility, probe.oid, &window, probe.ash_requests, most_rows);
    let (sql, params) = question(&LongWaits::OfThisNode(Some(&node)))
        .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("collection.unsupported")))?;
    let began = Instant::now();
    let rows = io.query_array_rows(&sql, ArrayParameter::Text(params), limits.rows + 1).await?;
    limits.spend(began.elapsed());
    let mut part = (rows.len() > limits.rows).then_some(SourcePart::FirstRows { of: None });
    let here = rows.iter().take(limits.rows).map(Sampled::decode).collect::<Result<Vec<_>>>()?;

    let mut asked = unexplained(&node, &here);
    let leaves_some_out = asked.len() > MOST_ASKED;
    if leaves_some_out {
        // Nobody asks about the shorter waits, so they aren't in the answer.
        asked.truncate(MOST_ASKED);
        part = part.or(Some(SourcePart::FirstRows { of: None }));
    }
    let others = if asked.is_empty() {
        OtherNodes::default()
    } else {
        // The statement is there for this node, so it is for all of them too.
        let question = |on: &[NodeId]| question(&LongWaits::OfRequests { requests: &asked, on });
        let mut others = ask_other_nodes(io, meta, question, limits, nodes).await?;
        if leaves_some_out && others.why_not_all == Some(NotAsked::OnlySilent) {
            // No node saw anything of a request that nobody asked about.
            others.why_not_all = Some(NotAsked::NoAnswer);
        }
        others
    };
    // An answer of all nodes can have opened an incident. It may only end with another one.
    if others.why_not_all.is_some_and(NotAsked::is_for_now) {
        part = part.or(Some(SourcePart::Because(WhyPartial::SilentMembers)));
    }
    let until = &probe.now;
    let from = from.to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let waits = long_waits(&node, probe.oid, here, others);
    let rows: Option<Vec<_>> = waits.iter().map(|wait| wait.counters(&from, until)).collect();
    Ok((rows.ok_or_else(super::invalid)?, part))
}

fn epoch(at: chrono::DateTime<chrono::Utc>) -> f64 {
    at.timestamp_micros() as f64 / 1_000_000.0
}

/// Whether the session shows the samples of all nodes already, or why it can't.
pub(super) async fn shows_all_nodes(
    io: &mut impl NoticeRead,
    compatibility: u32,
) -> Result<std::result::Result<bool, NotAsked>> {
    let Some(may_ask) = may_ask_all_nodes_sql(compatibility) else { return Ok(Err(NotAsked::NoView)) };
    let rows = io.query(may_ask, 1).await?;
    let [may] = rows.as_slice() else { return Err(super::invalid()) };
    let is_on = may.flag("is_on");
    Ok(match () {
        () if !may.flag("has_view") => Err(NotAsked::NoView),
        () if !is_on && !may.flag("may_set") => Err(NotAsked::NotAllowed),
        () => Ok(is_on),
    })
}

/// Each node goes through its own samples for this, so nobody asks without a reason. What some of them saw counts, even if
/// another one gives no answer, and so does everything else of the read.
async fn ask_other_nodes(
    io: &mut (impl NoticeRead + TimedQuery),
    meta: &Metadata,
    question: impl Fn(&[NodeId]) -> Option<(String, Vec<String>)>,
    limits: &mut Limits,
    nodes: &mut Others,
) -> Result<OtherNodes> {
    let is_on = match shows_all_nodes(io, meta.probe.compatibility).await? {
        Ok(is_on) => is_on,
        Err(why) => return Ok(OtherNodes::not_asked(why)),
    };
    let now = UtcInstant::parse(&meta.probe.now)?;
    let cluster = global::at_most(io, MAX_NODES).await?;
    let others = cluster.iter().filter(|node| **node != meta.node).map(|node| NodeId::parse(node));
    let others = others.collect::<Result<BTreeSet<_>>>()?;
    nodes.silent.retain(|node, _| others.contains(node));
    let mut silent: Vec<_> = others.iter().filter_map(|node| nodes.rests(node, &now)).collect();
    let asked: Vec<_> = others.into_iter().filter(|node| nodes.rests(node, &now).is_none()).collect();
    // With a question for each, nobody has to find out later which one gave no answer.
    let is_small = asked.len() <= MOST_QUESTIONS;
    let (mut alone, together): (Vec<_>, Vec<_>) =
        asked.into_iter().partition(|node| is_small || nodes.silent.contains_key(node));
    // If one of them is late again, the others have had their time before.
    alone.sort_by_key(|node| nodes.silent.get(node).map_or(0, |silence| silence.times + 1));
    let in_doubt = if is_small { alone.len() } else { alone.len().min(MOST_IN_DOUBT) };
    let mut unasked: BTreeSet<_> = alone.split_off(in_doubt).into_iter().collect();
    let shows = !is_on && !(alone.is_empty() && together.is_empty());
    if shows {
        io.query(&show_all_nodes_sql(true), 1).await?;
    }

    let at_once = together.len().div_ceil(MOST_QUESTIONS).max(NODES_AT_ONCE);
    let of_many = ask_each(io, together.chunks(at_once), &question, limits, Some(limits.time)).await?;
    let mut is_cut = !of_many.silent.is_empty();
    for node in of_many.silent {
        nodes.silent.insert(node, Silence { asked: now.clone(), within: limits.time, times: 0 });
    }
    if !alone.is_empty() {
        limits.shorten(io, FOR_A_SOURCE).await?;
    }
    let of_one = ask_each(io, alone.chunks(1), &question, limits, None).await?;
    for node in &of_one.answered {
        nodes.silent.remove(node);
    }
    for node in of_one.silent {
        let times = nodes.silent.get(&node).map_or(0, |silence| silence.times) + 1;
        let within_ms = Some(limits.time.as_millis() as u64);
        silent.push(SilentNode { node: node.as_str().to_owned(), asked: now.as_str().to_owned(), within_ms });
        nodes.silent.insert(node, Silence { asked: now.clone(), within: limits.time, times });
    }
    nodes.were_late = of_many.is_late || of_one.is_late;
    // The end of the read compares the session with its beginning.
    if shows {
        io.query(&show_all_nodes_sql(false), 1).await?;
    }

    silent.sort_by(|one, other| one.node.cmp(&other.node));
    unasked.extend(of_many.unasked.into_iter().chain(of_one.unasked));
    is_cut |= !unasked.is_empty() || of_many.is_cut || of_one.is_cut || silent.len() > MOST_SILENT;
    silent.truncate(MOST_SILENT);
    let has_answer = !(of_many.answered.is_empty() && of_one.answered.is_empty());
    let why_not_all = match () {
        () if is_cut => Some(NotAsked::NoAnswer),
        () if silent.is_empty() => None,
        () if has_answer => Some(NotAsked::OnlySilent),
        () => Some(NotAsked::NoAnswer),
    };
    let seen = of_many.seen.into_iter().chain(of_one.seen).collect();
    Ok(OtherNodes { seen, why_not_all, silent, unasked: Unasked::of(&unasked) })
}

/// What came back for some questions.
#[derive(Default)]
struct Heard {
    seen: Vec<Sampled>,
    answered: Vec<NodeId>,
    /// The nodes of each question that had no whole answer.
    silent: Vec<NodeId>,
    /// There was no time left for the questions to these.
    unasked: Vec<NodeId>,
    /// There was no room for all rows.
    is_cut: bool,
    /// A question ran out of time.
    is_late: bool,
}

/// One question for each part of the nodes, as long as the read has time for a node that hangs. Healthy nodes may also have
/// less time `for_all` of these questions together.
async fn ask_each(
    io: &mut impl NoticeRead,
    parts: std::slice::Chunks<'_, NodeId>,
    question: &impl Fn(&[NodeId]) -> Option<(String, Vec<String>)>,
    limits: &mut Limits,
    for_all: Option<Duration>,
) -> Result<Heard> {
    let mut heard = Heard::default();
    let (mut used, mut last) = (Duration::ZERO, Duration::ZERO);
    for some in parts {
        if !limits.has_room_for(limits.time) || for_all.is_some_and(|all| !has_time(used, last, all)) {
            heard.unasked.extend_from_slice(some);
            continue;
        }
        let asked = question(some).ok_or_else(super::invalid)?;
        let began = Instant::now();
        let told = ask(io, asked, limits).await?;
        last = began.elapsed();
        if told.silence == Some(Silent::Late) {
            heard.is_late = true;
            last = last.max(limits.time + MORE_THAN_ITS_LIMIT);
        }
        used += last;
        limits.spend(last);
        heard.seen.extend(told.seen);
        heard.is_cut |= told.is_cut;
        let nodes = if told.silence.is_some() { &mut heard.silent } else { &mut heard.answered };
        nodes.extend_from_slice(some);
    }
    Ok(heard)
}

/// Whether at least half of the next question fits into the time for all of them, if it takes as long as the last one. On
/// overloaded nodes each of them needs almost all of that time, and the answer stays incomplete anyway.
fn has_time(used: Duration, last: Duration, all: Duration) -> bool {
    used + last / 2 < all
}

/// How a question had no whole answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Silent {
    /// The server said at once that it skips a node, or refused the question.
    Skipped,
    /// It ran out of time.
    Late,
}

struct Told {
    /// What the other nodes of the question saw counts, even if one of them was skipped.
    seen: Vec<Sampled>,
    /// There was no room for all rows.
    is_cut: bool,
    silence: Option<Silent>,
}

async fn ask(io: &mut impl NoticeRead, (sql, params): (String, Vec<String>), limits: &Limits) -> Result<Told> {
    let (session, notices) = (io.connection_generation(), io.notices());
    let answer = global::ask(io, &sql, Some(ArrayParameter::Text(params)), limits.rows + 1).await;
    let skipped = (io.notices() != notices).then_some(Silent::Skipped);
    let goes_on = slow_source::is_same_session(session, io.connection_generation());
    match answer {
        Ok(rows) => {
            let seen = rows.iter().take(limits.rows).map(Sampled::decode).collect::<Result<_>>()?;
            Ok(Told { seen, is_cut: rows.len() > limits.rows, silence: skipped })
        }
        Err(error) => {
            let reason = MissingReason::of(error.clone(), refused_only_this_statement);
            let is_late = slow_source::failure(&reason, limits.time, goes_on).is_some();
            let is_refused = matches!(reason, Ok(MissingReason::Refused { .. })) && goes_on;
            let silence = Some(if is_late { Silent::Late } else { Silent::Skipped });
            if is_late || is_refused { Ok(Told { seen: vec![], is_cut: false, silence }) } else { Err(error) }
        }
    }
}

#[cfg(test)]
mod tests;
