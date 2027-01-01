//! The requests that waited long, from this node's samples, and from those of the others only if nobody here saw why.
use super::{metadata::Metadata, operational::WINDOW_MINUTES};
use crate::{
    docdb::{LongWaits, NodeId, Visibility, Window, long_waits_sql},
    family::session::refused_only_this_statement,
    long_waits::{NotAsked, OtherNodes, Sampled, long_waits, unexplained},
    probe::{may_ask_all_nodes_sql, show_all_nodes_sql},
    reads::{global, resources::MAX_NODES},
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
    text_query::{ArrayParameter, NoticeRead},
};
use std::time::{Duration, Instant};

/// How many requests the other nodes are asked about at once, the longest waits first.
const MOST_ASKED: usize = 100;
/// So many nodes get a question together. The server asks them one after another, and on a busy cluster each needs up to 80 ms.
const NODES_AT_ONCE: usize = 4;
/// In a cluster with more nodes than that, more of them share a question. So a read never sends more of these than it may.
const MOST_QUESTIONS: usize = 5;

pub struct Limits {
    pub rows: usize,
    /// Each statement has this time.
    pub time: Duration,
}

/// One node that hangs or has no SQL costs the whole time limit, and the next question would only end the same way.
const RESTS: chrono::TimeDelta = chrono::TimeDelta::minutes(30);

/// What this node knows about the answers of the others.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Others {
    /// When they last gave no whole answer. The next read of the same provider gets it.
    pub silent_since: Option<UtcInstant>,
    /// One of them has just left another question of this read without an answer, or gave it so late that this one would run
    /// out of time.
    pub one_hangs: bool,
    /// The question to them ran out of time. The read has room for only a few of those.
    pub were_late: bool,
}

impl Others {
    fn why_not_asked(&self, now: &UtcInstant) -> Option<NotAsked> {
        let rests = |since: &UtcInstant| (now.datetime() - since.datetime()).abs() < RESTS;
        if self.one_hangs {
            return Some(NotAsked::OneHangs);
        }
        self.silent_since.as_ref().is_some_and(rests).then_some(NotAsked::Rests)
    }
}

/// The rows, and why they aren't all.
pub async fn read(
    io: &mut impl NoticeRead,
    meta: &Metadata,
    limits: &Limits,
    nodes: &mut Others,
) -> Result<(Vec<NativeCounterSet>, Option<SourcePart>)> {
    let probe = &meta.probe;
    let now = parse_utc_instant(&probe.now).map_err(|_| super::invalid())?;
    let from = now - chrono::TimeDelta::minutes(WINDOW_MINUTES.into());
    let window = Window::from_epoch_seconds(epoch(from), epoch(now))?;
    let node = NodeId::parse(&meta.node)?;
    let visibility = probe.statement_role.map_or(Visibility::AllStatistics, Visibility::OwnRole);
    let question = |whose: &LongWaits<'_>| {
        long_waits_sql(whose, visibility, probe.oid, &window, probe.ash_requests, limits.rows as u32)
    };
    let (sql, params) = question(&LongWaits::OfThisNode(Some(&node)))
        .ok_or_else(|| Error::new(ErrorCode::Unsupported, t!("collection.unsupported")))?;
    let rows = io.query_array_rows(&sql, ArrayParameter::Text(params), limits.rows + 1).await?;
    let mut part = (rows.len() > limits.rows).then_some(SourcePart::FirstRows { of: None });
    let here = rows.iter().take(limits.rows).map(Sampled::decode).collect::<Result<Vec<_>>>()?;

    let mut asked = unexplained(&node, &here);
    if asked.len() > MOST_ASKED {
        // Nobody asks about the shorter waits, so they aren't in the answer.
        asked.truncate(MOST_ASKED);
        part = part.or(Some(SourcePart::FirstRows { of: None }));
    }
    let others = if asked.is_empty() {
        OtherNodes::default()
    } else if let Some(why) = nodes.why_not_asked(&UtcInstant::parse(&probe.now)?) {
        OtherNodes::not_asked(why)
    } else {
        // The statement is there for this node, so it is for all of them too.
        let question = |on: &[NodeId]| question(&LongWaits::OfRequests { requests: &asked, on });
        let answer = ask_other_nodes(io, meta, question, limits, &mut nodes.were_late).await?;
        let is_silent = answer.why_not_all == Some(NotAsked::NoAnswer);
        nodes.silent_since = is_silent.then(|| UtcInstant::parse(&probe.now)).transpose()?;
        answer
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
    io: &mut impl NoticeRead,
    meta: &Metadata,
    question: impl Fn(&[NodeId]) -> Option<(String, Vec<String>)>,
    limits: &Limits,
    were_late: &mut bool,
) -> Result<OtherNodes> {
    let is_on = match shows_all_nodes(io, meta.probe.compatibility).await? {
        Ok(is_on) => is_on,
        Err(why) => return Ok(OtherNodes::not_asked(why)),
    };
    let nodes = global::at_most(io, MAX_NODES).await?;
    let others = nodes.iter().filter(|node| **node != meta.node).map(|node| NodeId::parse(node));
    let others = others.collect::<Result<Vec<_>>>()?;
    if !is_on {
        io.query(&show_all_nodes_sql(true), 1).await?;
    }
    let mut answer = OtherNodes::default();
    let (began, mut last) = (Instant::now(), Duration::ZERO);
    for some in others.chunks(others.len().div_ceil(MOST_QUESTIONS).max(NODES_AT_ONCE)) {
        let asked = question(some).ok_or_else(super::invalid)?;
        let before = began.elapsed();
        let seen = if has_time(before, last, limits.time) { ask(io, asked, limits, were_late).await? } else { None };
        last = began.elapsed().saturating_sub(before);
        // The next question could only meet the same node, or end as late.
        let Some(seen) = seen else {
            answer.why_not_all = Some(NotAsked::NoAnswer);
            break;
        };
        answer.seen.extend(seen);
    }
    // The end of the read compares the session with its beginning.
    if !is_on {
        io.query(&show_all_nodes_sql(false), 1).await?;
    }
    Ok(answer)
}

/// Whether at least half of the next question fits into the time for all of them, if it takes as long as the last one. On
/// overloaded nodes each of them needs almost all of that time, and the answer stays incomplete anyway.
fn has_time(used: Duration, last: Duration, all: Duration) -> bool {
    used + last / 2 < all
}

/// `None` if one of these nodes gave no whole answer.
async fn ask(
    io: &mut impl NoticeRead,
    (sql, params): (String, Vec<String>),
    limits: &Limits,
    were_late: &mut bool,
) -> Result<Option<Vec<Sampled>>> {
    let (session, notices) = (io.connection_generation(), io.notices());
    let answer = global::ask(io, &sql, Some(ArrayParameter::Text(params)), limits.rows + 1).await;
    let is_whole = io.notices() == notices;
    let goes_on = slow_source::is_same_session(session, io.connection_generation());
    match answer {
        Ok(rows) if is_whole && rows.len() <= limits.rows => {
            rows.iter().map(Sampled::decode).collect::<Result<_>>().map(Some)
        }
        Ok(_) => Ok(None),
        Err(error) => {
            let reason = MissingReason::of(error.clone(), refused_only_this_statement);
            *were_late = slow_source::failure(&reason, limits.time, goes_on).is_some();
            let is_refused = matches!(reason, Ok(MissingReason::Refused { .. })) && goes_on;
            if *were_late || is_refused { Ok(None) } else { Err(error) }
        }
    }
}

#[cfg(test)]
mod tests;
