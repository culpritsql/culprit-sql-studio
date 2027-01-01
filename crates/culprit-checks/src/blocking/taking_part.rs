//! Who took part in a case, as one read shows it: what each session did and ran, and who waited for whom.
//!
//! It blames nobody. The end of a chain is a session, and the statement next to it is only what it ran at that moment.
use super::earlier_texts;
use super::inner_lock;
use super::last_request::{took_the_lock, transaction_start};
use super::waits::{WaitGroup, Waits, is_own_request, session_party, waited_ms, waits_for_lock};
use crate::case::{may_be_responsible, shorten_texts};
use culprit_check_kit::query_memory::{Having, Reservation, awaited_queue, had_at_most};
use culprit_model::{
    ActivityKey, Counter, NativeIdentity, Result,
    coverage::QueryMemoryGap,
    derived_diagnosis::{
        DerivedLockBasis, DerivedObjectKind, DerivedParticipantRole as Role, DerivedSessionState, DerivedUnseen,
        DerivedWaitBasis,
    },
    plan::{DefinitionPayload, PayloadUnavailable},
    wait_resources::{ObservedWaitResource, WaitResourceKind},
    waits::WaitMechanism,
};
use culprit_protocol::{
    ActivityWaitOwner, DiagnosticCaptureRef, DiagnosticEvidenceRef,
    activity::{
        ActivityBlockingStatus, ActivityFrameEvidence, ActivityIndex, ActivityLock, ActivityPoint, ActivitySession,
        ActivityWaitClass, AskedChain, ChainAnswer, ChainMember, ChainRead, ChainReads, LockTaker, LockedObject,
        NativeSessionDetails, PreviousRequest, QueryMemory, RequestCode, RequestPoint, RequestWork, SessionKind,
        WorkText,
    },
    blocking::{BlockingClassifier, Contended, WaitNode, WaitPosition},
    derived_diagnosis::participants::{
        DerivedActor, DerivedEarlierText, DerivedPartProof, DerivedParticipant, DerivedParticipantStatement,
        DerivedParticipants, DerivedRelation, DerivedSharedWait, DerivedSighting, DerivedStatementProof,
        DerivedStatementSupport, DerivedWaitBlocker, DerivedWaitCount, DerivedWaitEdge, DerivedWaitResource,
        DerivedWhen, MAX_PARTICIPANTS, MAX_SHARED_WAITS, MAX_WAIT_EDGES, ResponsiblePart,
    },
    wait_semantics::WaitRules,
};
use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// The rows of one read, when they were read, and the receipt of each of them.
pub struct SeenAt<'f, 'a, Row> {
    pub index: &'f ActivityIndex<'a, Row>,
    pub receipts: &'f BTreeMap<ActivityKey, &'a DiagnosticEvidenceRef>,
    pub at: &'f str,
    pub sees_every_waiter: bool,
    /// The follow-ups that read the texts of what these rows only name.
    pub answers: ChainReads<'f, Row>,
    /// A read before this case that has the texts of the same statements.
    pub earlier: Option<ChainRead<'f, Row>>,
    /// Who had memory for queries and has no row here.
    pub query_memory: Option<&'f QueryMemoryGap>,
    /// What the engine's names of waits mean. Without them nobody is known to wait for its client.
    pub wait_rules: &'f WaitRules,
    /// The request that was over when somebody asked what it ran.
    pub ended: Option<&'f ActivityKey>,
}

impl<'f, 'a, Row> SeenAt<'f, 'a, Row> {
    pub fn new(
        index: &'f ActivityIndex<'a, Row>,
        receipts: &'f BTreeMap<ActivityKey, &'a DiagnosticEvidenceRef>,
        at: &'f str,
        sees_every_waiter: bool,
    ) -> Self {
        Self {
            index,
            receipts,
            at,
            sees_every_waiter,
            answers: ChainReads::default(),
            earlier: None,
            query_memory: None,
            wait_rules: &WaitRules::NONE,
            ended: None,
        }
    }

    pub fn with_wait_rules(self, wait_rules: &'f WaitRules) -> Self {
        Self { wait_rules, ..self }
    }

    pub fn with_ended_request(self, ended: Option<&'f ActivityKey>) -> Self {
        Self { ended, ..self }
    }

    /// For rows that nobody has recorded.
    pub fn with_receipts(self, receipts: &'f BTreeMap<ActivityKey, &'a DiagnosticEvidenceRef>) -> Self {
        Self { receipts, ..self }
    }
}

impl<'f, 'a, Row: culprit_protocol::activity::ActivityFrameEntry, Source>
    From<&'f ActivityFrameEvidence<'a, Row, Source>> for SeenAt<'f, 'a, Row>
{
    fn from(frame: &'f ActivityFrameEvidence<'a, Row, Source>) -> Self {
        let native = frame.native();
        let seen = Self::new(frame.index(), frame.references(), &native.at, frame.sees_all(SessionKind::Waits));
        Self { query_memory: native.coverage.query_memory.as_ref(), ..seen }
    }
}

impl<'f, N: NativeSessionDetails + Clone, L: Clone> SeenAt<'f, '_, RequestPoint<N, L>> {
    pub fn with_answers(self, answers: &'f [ChainRead<'f, RequestPoint<N, L>>]) -> Self {
        Self { answers: answers.into(), ..self }
    }

    pub fn with_earlier(self, earlier: Option<ChainRead<'f, RequestPoint<N, L>>>) -> Self {
        Self { earlier, ..self }
    }

    /// The row with its text. One from before this case comes with its receipt, and only if there is no other.
    pub(super) fn with_text<'r>(
        &self,
        row: &'r RequestPoint<N, L>,
    ) -> (Cow<'r, RequestPoint<N, L>>, Option<DerivedEarlierText>) {
        let own = self.answers.texts_of(row);
        let shown = own.fold(Cow::Borrowed(row), |shown, text| Cow::Owned(with_text(shown.into_owned(), text)));
        let gone = DefinitionPayload::Unavailable { reason: PayloadUnavailable::SessionMovedOn };
        let shown = match self.ended == Some(&row.key) && !shows_a_text(&shown) {
            true => Cow::Owned(with_text(shown.into_owned(), WorkText { statement: &gone, code: None })),
            false => shown,
        };
        let earlier = self.earlier.as_ref().filter(|_| !shows_a_text(&shown));
        match earlier.and_then(|read| earlier_texts::text_and_receipt(read, row)) {
            Some((text, receipt)) => (Cow::Owned(with_text(shown.into_owned(), text)), Some(receipt)),
            None => (shown, None),
        }
    }
}

fn shows_a_text<N, L>(row: &RequestPoint<N, L>) -> bool {
    let batch = row.code.as_ref().and_then(RequestCode::batch);
    let ended = row.previous.as_ref().and_then(PreviousRequest::text);
    [Some(&row.statement), batch, ended].into_iter().flatten().any(DefinitionPayload::is_available)
}

/// A text that the row already shows stays. As long as there is none, the last read says why.
fn with_text<N, L>(mut row: RequestPoint<N, L>, text: WorkText<'_>) -> RequestPoint<N, L> {
    let nobody_asked = PayloadUnavailable::NotCollected;
    if row.idle {
        let has_ended_work = match &row.previous {
            Some(PreviousRequest::Code { code }) => code.is_known(),
            Some(PreviousRequest::Statement { .. }) => true,
            None => false,
        };
        if let Some(code) = text.code.filter(|_| !has_ended_work) {
            row.previous = Some(PreviousRequest::Code { code: code.clone() });
        }
        return row;
    }
    if !row.statement.is_available() && *text.statement != (DefinitionPayload::Unavailable { reason: nobody_asked }) {
        row.statement = text.statement.clone();
    }
    if let Some(code) = text.code.filter(|_| !row.code.as_ref().is_some_and(RequestCode::is_known)) {
        row.code = Some(code.clone());
    }
    row
}

/// Everybody whom waits connect with `key`, and everybody who waits for the same as others in this case. If the request
/// itself waited for the memory of a query or for the log rate, also everybody who had much of it.
///
/// One case has a fixed size. The request itself comes first, then those at the end of a chain, those in the middle, those
/// who used up the log rate, those who had the most, and the ones who waited longest. The others are counted.
pub fn taking_part<N: NativeSessionDetails + Clone, L: ActivityLock + Clone>(
    seen: &SeenAt<'_, '_, RequestPoint<N, L>>,
    key: &ActivityKey,
    contended: Option<&Contended>,
    classifier: &(impl BlockingClassifier + ?Sized),
) -> Result<DerivedParticipants> {
    let waits = Waits::for_anything(seen.index, seen.sees_every_waiter);
    let (groups, candidates) = candidates(seen, &waits, key, contended);
    let queue = awaited_memory(seen, key);
    let case = Case { seen, contended, groups, candidates, queue, classifier };
    largest_that_fits(|most| case.listing(most))
}

/// Compare the native work and its query hash before borrowing one waiter's SQL for the others.
fn work_version<N, L>(row: &RequestPoint<N, L>) -> (RequestWork<'_>, Option<&str>) {
    (row.work(), row.query_hash.as_deref())
}

/// The others that a follow-up asks about: those of the chain, those who wait for the same, and those who had much of what
/// ran short. Those who blocked or used it up come first, because one question has room for few of them. Of those who only wait and all run the same, one is enough: its text is the text of all.
///
/// A server that forgets what has ended can't answer, so nobody is asked about there.
pub fn rest_of_the_chain<N: NativeSessionDetails + Clone, L: ActivityLock + Clone>(
    seen: &SeenAt<'_, '_, RequestPoint<N, L>>,
    key: &ActivityKey,
    contended: Option<&Contended>,
) -> AskedChain {
    let waits = Waits::for_anything(seen.index, seen.sees_every_waiter);
    let (_, candidates) = candidates(seen, &waits, key, contended);
    let mut known: Vec<_> = seen.index.by_key().get(key).map(|row| work_version(row)).into_iter().collect();
    let mut others = Vec::new();
    for one in &candidates {
        let Some(row) = one.row.filter(|row| row.key != *key) else { continue };
        let work = work_version(row);
        let is_new = work.0 == RequestWork::Unnamed || !known.contains(&work);
        known.push(work);
        let forgets = row.session_context.as_ref().is_some_and(|session| !session.remembers_ended_work());
        if !forgets && (one.waiters > 0 || is_new) {
            others.push(ChainMember::of(row));
        }
    }
    AskedChain::of(others)
}

/// The rank of somebody whom nobody waits for.
const ONLY_WAITS: u8 = 4;
/// So many of those who had what ran short come before the ones who only wait.
const LARGEST: usize = 8;
/// Many small changes are normal. A transaction that has written less to the log is never a reason why its rate ran short.
const MUCH_LOG: u64 = 1024 * 1024;
/// It is one if it has written at least one part in so many of what all the transactions of running requests have.
const LOG_PARTS: u64 = 10;

/// The groups of a case, and everybody in it.
type Concerned<'w, 'a, Row> = (Vec<&'w WaitGroup<'a, Row>>, Vec<Candidate<'a, Row>>);

/// Everybody whom the case concerns, the most useful ones first.
fn candidates<'w, 'a, N: NativeSessionDetails, L: ActivityLock>(
    seen: &SeenAt<'_, 'a, RequestPoint<N, L>>,
    waits: &'w Waits<'a, RequestPoint<N, L>>,
    key: &ActivityKey,
    contended: Option<&Contended>,
) -> Concerned<'w, 'a, RequestPoint<N, L>> {
    let own = session_party(&key.session);
    let wanted = |row: &RequestPoint<N, L>| contended.is_some_and(|contended| row.waits_for(contended));
    let concerns = |group: &&WaitGroup<'_, RequestPoint<N, L>>| {
        group.node(&own).is_some() || group.edges.iter().any(|edge| wanted(edge.waiter))
    };
    let groups: Vec<_> = waits.groups.iter().filter(concerns).collect();
    let mut candidates: Vec<_> = groups.iter().flat_map(|group| parties(seen, group)).collect();
    let known: BTreeSet<_> = candidates.iter().filter_map(|one| Some(&one.row?.key)).collect();
    let alone = |row: &&&RequestPoint<N, L>| (row.key == *key || wanted(row)) && !known.contains(&row.key);
    let alone: Vec<_> = seen.index.by_key().values().filter(alone).copied().collect();
    candidates.extend(alone.into_iter().map(Candidate::alone));
    let writers = log_writers(seen, key);
    for one in &mut candidates {
        if one.row.is_some_and(|row| writers.contains(&row.key)) {
            one.roles.push(Role::Contributor);
            one.part = Some(Part::WroteLog);
        }
    }
    candidates.sort_by_key(|one| (one.rank(key), Reverse(one.waiters), Reverse(one.waited()), one.label()));
    let mut having = having_most(seen, key, &candidates);
    // However many wait, there is room for those who had what they wait for.
    let first = candidates.partition_point(|one| one.rank(key) < ONLY_WAITS);
    let largest = having.drain(..having.len().min(LARGEST)).collect::<Vec<_>>();
    candidates.splice(first..first, largest);
    candidates.append(&mut having);
    if matches!(contended, Some(Contended::Client(_))) {
        candidates = each_host_and_work_first(candidates);
    }
    (groups, candidates)
}

/// Many programs have the name that their driver gives them, so two of them can look like one client. Every host and
/// everything that they run comes once before any of it comes again, so that a reader sees who they are.
fn each_host_and_work_first<N, L>(
    candidates: Vec<Candidate<'_, RequestPoint<N, L>>>,
) -> Vec<Candidate<'_, RequestPoint<N, L>>> {
    let mut known = Vec::new();
    let (mut first, again): (Vec<_>, Vec<_>) = candidates.into_iter().partition(|one| {
        let host = |row: &RequestPoint<N, L>| row.client.as_ref()?.host.clone();
        let kind = one.row.map(|row| (host(row), row.work()));
        let is_new = !known.contains(&kind);
        if is_new {
            known.push(kind);
        }
        is_new || one.waiters > 0
    });
    first.extend(again);
    first
}

/// What this request itself waited for.
fn own_wait<N: NativeSessionDetails, L: ActivityLock>(
    seen: &SeenAt<'_, '_, RequestPoint<N, L>>,
    key: &ActivityKey,
) -> Option<ActivityWaitClass> {
    seen.index.by_key().get(key)?.request_wait()?.class
}

/// The others who had memory for their queries while this request waited for some, or whose open transaction had written
/// much to the log while it waited for the log rate, the most first. That shows who had much, and not who used it up.
fn having_most<'a, N: NativeSessionDetails, L: ActivityLock>(
    seen: &SeenAt<'_, 'a, RequestPoint<N, L>>,
    key: &ActivityKey,
    known: &[Candidate<'a, RequestPoint<N, L>>],
) -> Vec<Candidate<'a, RequestPoint<N, L>>> {
    let own = own_wait(seen, key);
    let queue = awaited_memory(seen, key);
    let reserved = |row: &RequestPoint<N, L>, queries: &[QueryMemory]| {
        let had = Reservation::of(queue.as_ref()?, queries, None)?;
        let native = row.wait.as_ref().and_then(|wait| wait.native_type.as_deref());
        let sends =
            native.and_then(|native| seen.wait_rules.mechanism(native)) == Some(WaitMechanism::ClientResultOutput);
        Some(had.waiting_for_client(sends))
    };
    let had = |row: &RequestPoint<N, L>| match own {
        Some(ActivityWaitClass::ExecutionGrant) => {
            let queries = memory_of(row);
            match reserved(row, queries) {
                Some(had) => Some((had.held().amount.get(), Some(Part::HadMemory(had)))),
                // Nobody knows whether they had what this request waited for.
                None => Some((had_at_most(queue.as_ref(), queries).get(), None)),
            }
        }
        Some(ActivityWaitClass::LogRateGovernance) => {
            Some((written(row), None)).filter(|(bytes, _)| *bytes >= MUCH_LOG)
        }
        _ => None,
    };
    let known: BTreeSet<_> = known.iter().filter_map(|one| Some(&one.row?.key)).collect();
    let others = seen.index.by_key().values().filter(|row| !known.contains(&row.key));
    let having = others.filter_map(|&row| Some((had(row)?, row))).filter(|((amount, _), _)| *amount > 0);
    let mut having: Vec<_> = having.map(|((amount, part), row)| (Reverse(amount), row, part)).collect();
    having.sort_by_key(|(amount, row, _)| (*amount, &row.key));
    let candidate = |(_, row, part): (_, _, Option<Part>)| {
        let roles = part.as_ref().and_then(Part::memory).map_or(&[Role::Context][..], Reservation::roles);
        Candidate { roles: roles.to_vec(), part, ..Candidate::alone(row) }
    };
    having.into_iter().map(candidate).collect()
}

/// The queue in which this request waited for memory. `None` if it waited for something else, or if nobody knows it.
pub(super) fn awaited_memory<'a, N: NativeSessionDetails, L: ActivityLock>(
    seen: &SeenAt<'_, 'a, RequestPoint<N, L>>,
    key: &ActivityKey,
) -> Option<NativeIdentity> {
    if own_wait(seen, key) != Some(ActivityWaitClass::ExecutionGrant) {
        return None;
    }
    let rows = seen.index.by_key();
    awaited_queue(memory_of(rows.get(key)?), rows.values().map(|row| memory_of(row))).cloned()
}

/// Nothing also if the server doesn't say it.
fn memory_of<S: ActivitySession, L>(row: &ActivityPoint<S, L>) -> &[QueryMemory] {
    row.session_context.query_memory().unwrap_or_default()
}

/// Whether the request is one of those who have the most of this shortage, so that a case about it names them first. Only
/// of the memory for queries can somebody have much who does nothing.
pub fn has_most_of<S: ActivitySession, L: ActivityLock>(
    index: &ActivityIndex<'_, ActivityPoint<S, L>>,
    contended: &Contended,
    row: &ActivityPoint<S, L>,
) -> bool {
    if *contended != Contended::Shortage(ActivityWaitClass::ExecutionGrant) {
        return false;
    }
    let rows = || index.by_key().values().copied();
    let awaited = awaited_queue(&[], rows().map(memory_of));
    let reserved = |row: &ActivityPoint<S, L>| had_at_most(awaited, memory_of(row)).get();
    let own = reserved(row);
    let more = rows().filter(|other| (Reverse(reserved(other)), &other.key) < (Reverse(own), &row.key));
    own > 0 && more.count() < LARGEST
}

/// What its open transaction had written to the log. Zero also if the server doesn't say it.
fn written<N: NativeSessionDetails, L: ActivityLock>(row: &RequestPoint<N, L>) -> u64 {
    row.session_context.transaction_log().map_or(0, |log| log.bytes.get())
}

/// Who used up the log rate for which this request waited: those who wait for it too, so that they are writing, and whose
/// transactions have written a good part of all. Many writers with a small part each are no reason one by one.
fn log_writers<'a, N: NativeSessionDetails, L: ActivityLock>(
    seen: &SeenAt<'_, 'a, RequestPoint<N, L>>,
    key: &ActivityKey,
) -> BTreeSet<&'a ActivityKey> {
    let log_rate = Some(ActivityWaitClass::LogRateGovernance);
    if own_wait(seen, key) != log_rate {
        return BTreeSet::new();
    }
    let running = || seen.index.by_key().values().copied().filter(|row| !row.idle);
    let all = running().map(written).fold(0, u64::saturating_add);
    let writes = |row: &&RequestPoint<N, L>| row.request_wait().is_some_and(|wait| wait.class == log_rate);
    let much = |row: &&RequestPoint<N, L>| written(row) >= MUCH_LOG.max(all / LOG_PARTS);
    running().filter(writes).filter(much).map(|row| &row.key).collect()
}

/// What was seen of so many can use up the space of a case before their number does, even with the beginnings of their
/// texts.
pub(crate) fn largest_that_fits(listing: impl Fn(usize) -> Result<DerivedParticipants>) -> Result<DerivedParticipants> {
    let listing = |most| {
        let mut taken = listing(most)?;
        shorten_texts(&mut taken);
        Ok(taken)
    };
    let mut listed = (1..=MAX_PARTICIPANTS).rev().step_by(3).map(&listing);
    listed.find(|taken| taken.as_ref().map_or(true, DerivedParticipants::is_valid)).unwrap_or_else(|| listing(1))
}

struct Case<'c, 'f, 'a, N, L, C: ?Sized> {
    seen: &'c SeenAt<'f, 'a, RequestPoint<N, L>>,
    contended: Option<&'c Contended>,
    groups: Vec<&'c WaitGroup<'a, RequestPoint<N, L>>>,
    candidates: Vec<Candidate<'a, RequestPoint<N, L>>>,
    /// In which the request itself waited for memory.
    queue: Option<NativeIdentity>,
    classifier: &'c C,
}

/// What somebody did that made something run short.
enum Part {
    WroteLog,
    HadMemory(Reservation),
}

impl Part {
    fn memory(&self) -> Option<&Reservation> {
        match self {
            Self::HadMemory(had) => Some(had),
            Self::WroteLog => None,
        }
    }
}

struct Candidate<'a, Row> {
    party: ActivityWaitOwner,
    /// `None` if only others named it, or if nothing says which of its requests they waited for.
    row: Option<&'a Row>,
    /// All of its requests, if nothing says which of them the others waited for.
    requests: Vec<&'a Row>,
    roles: Vec<Role>,
    part: Option<Part>,
    waits: Option<bool>,
    unseen: Option<DerivedUnseen>,
    /// How many requests waited for it directly, named or only counted.
    waiters: usize,
    named_by: Vec<&'a DiagnosticEvidenceRef>,
}

/// The participants of one group: a blocker once, and every request that waits.
fn parties<'a, N: NativeSessionDetails, L: ActivityLock>(
    seen: &SeenAt<'_, 'a, RequestPoint<N, L>>,
    group: &WaitGroup<'a, RequestPoint<N, L>>,
) -> Vec<Candidate<'a, RequestPoint<N, L>>> {
    let mut found = Vec::new();
    for node in &group.nodes {
        let waits = |row: &&&RequestPoint<N, L>| group.edges.iter().any(|edge| edge.waiter.key == row.key);
        let waiting: Vec<_> = node.rows.iter().filter(waits).copied().collect();
        let only_row = match node.rows.as_slice() {
            [row] => Some(*row),
            _ => None,
        };
        if node.waiters > 0 {
            let affected = only_row.filter(|row| waiting.iter().any(|one| one.key == row.key) && is_own_request(row));
            let position = match node.position {
                _ if has_let_go_of_its_page(node, group) => Role::Context,
                WaitPosition::Waits => Role::IntermediateBlocker,
                WaitPosition::End => Role::HeadBlocker,
                WaitPosition::LastKnown => Role::LastKnownBlocker,
            };
            let names = |edge: &&super::waits::WaitEdge<'a, RequestPoint<N, L>>| edge.owner == Some(&node.party);
            let named_by = group.edges.iter().filter(names).filter_map(|edge| seen.receipts.get(&edge.waiter.key));
            found.push(Candidate {
                party: node.party.clone(),
                row: only_row,
                requests: if only_row.is_none() { node.rows.clone() } else { Vec::new() },
                roles: std::iter::once(position).chain(affected.map(|_| Role::Affected)).collect(),
                part: None,
                waits: waited(node.position),
                unseen: node.unseen.clone(),
                waiters: node.waiters,
                named_by: named_by.copied().collect(),
            });
        }
        if node.waiters == 0 || only_row.is_none() {
            found.extend(waiting.into_iter().map(Candidate::waiting));
        }
    }
    found
}

/// A page in memory belongs to a session only while a statement works on it. If the session that the server names runs
/// nothing, it doesn't have the page any more, and nothing says who does.
fn has_let_go_of_its_page<N, L>(
    node: &WaitNode<'_, RequestPoint<N, L>>,
    group: &WaitGroup<'_, RequestPoint<N, L>>,
) -> bool {
    let waits_for_a_page = |row: &RequestPoint<N, L>| {
        let resources = row.wait.as_ref().map(|wait| wait.identified_resources.as_slice()).unwrap_or_default();
        !resources.is_empty() && resources.iter().all(|resource| resource.kind == WaitResourceKind::MemoryPage)
    };
    let behind: Vec<_> = group.edges.iter().filter(|edge| edge.owner == Some(&node.party)).collect();
    // Of those whom the server only counted, nobody knows what they wait for.
    !node.rows.is_empty()
        && node.rows.iter().all(|row| row.key.request.is_none())
        && !behind.is_empty()
        && behind.iter().all(|edge| waits_for_a_page(edge.waiter))
}

fn waited(position: WaitPosition) -> Option<bool> {
    match position {
        WaitPosition::Waits => Some(true),
        WaitPosition::End => Some(false),
        WaitPosition::LastKnown => None,
    }
}

impl<'a, N: NativeSessionDetails, L> Candidate<'a, RequestPoint<N, L>> {
    fn waiting(row: &'a RequestPoint<N, L>) -> Self {
        Self { waits: Some(true), ..Self::alone(row) }
    }

    /// Nobody waited for it, and this read doesn't name whom it waited for.
    fn alone(row: &'a RequestPoint<N, L>) -> Self {
        Self {
            party: session_party(&row.key.session),
            row: Some(row),
            requests: Vec::new(),
            roles: vec![if is_affected(row) { Role::Affected } else { Role::Context }],
            part: None,
            waits: None,
            unseen: None,
            waiters: 0,
            named_by: Vec::new(),
        }
    }

    fn rank(&self, key: &ActivityKey) -> u8 {
        if self.row.is_some_and(|row| row.key == *key) {
            0
        } else if self.roles.iter().any(|role| matches!(role, Role::HeadBlocker | Role::LastKnownBlocker)) {
            1
        } else if self.waiters > 0 {
            2
        } else if self.roles.contains(&Role::Contributor) {
            3
        } else {
            ONLY_WAITS
        }
    }

    fn waited(&self) -> Option<Counter> {
        self.row.and_then(waited_ms)
    }

    /// Keeps the order the same in every reading of the same rows.
    fn label(&self) -> (ActivityWaitOwner, Option<ActivityKey>) {
        (self.party.clone(), self.row.map(|row| row.key.clone()))
    }
}

/// Nobody knows whether the request that stands for those whom the server only counted waits itself.
fn is_affected<N: NativeSessionDetails, L>(row: &RequestPoint<N, L>) -> bool {
    is_own_request(row) && row.unnamed_waiters().is_none()
}

/// The IDs of the listed ones: a blocker by its session, a request by its key.
#[derive(Default)]
struct Listed<'c> {
    blockers: BTreeMap<&'c ActivityWaitOwner, String>,
    requests: BTreeMap<&'c ActivityKey, String>,
}

impl<N: NativeSessionDetails + Clone, L: ActivityLock + Clone, C: BlockingClassifier + ?Sized>
    Case<'_, '_, '_, N, L, C>
{
    fn listing(&self, most: usize) -> Result<DerivedParticipants> {
        let mut taken = DerivedParticipants::default();
        let mut listed = Listed::default();
        let mut work = Vec::new();
        for one in self.candidates.iter().take(most) {
            let Some(participant) = self.participant(one) else { continue };
            let id = taken.add(participant?)?;
            work.extend(self.work_of(one, &id).transpose()?);
            if one.waiters > 0 {
                listed.blockers.insert(&one.party, id.clone());
            }
            if let Some(row) = one.row {
                listed.requests.insert(&row.key, id);
            }
        }
        taken.omitted_entries = count(self.candidates.len() - taken.entries.len());
        let is_waited_for = self.candidates.iter().any(|one| one.waiters > 0);
        taken.misses_waiters = is_waited_for && !self.seen.sees_every_waiter;
        self.count_who_had_memory(&listed, &mut taken);
        self.connect(&listed, &mut taken)?;
        self.share(&mut taken)?;
        work.into_iter().try_for_each(|part| taken.blame(part))?;
        Ok(taken)
    }

    /// The job or the maintenance behind a session for which others waited and that waited for nobody.
    fn work_of(&self, one: &Candidate<'_, RequestPoint<N, L>>, id: &str) -> Option<Result<ResponsiblePart>> {
        let is_end = one.roles.iter().any(|role| matches!(role, Role::HeadBlocker | Role::Holder));
        let row = one.row.filter(|_| is_end)?;
        let (kind, name) = row.session_context.as_ref()?.native.as_ref()?.works_for()?;
        let when = vec![DerivedWhen::look(self.seen.at)];
        let proof = DerivedPartProof::RanAsParticipant { participant: id.into(), when };
        Some(name.responsible(kind, proof, vec![(*self.seen.receipts.get(&row.key)?).clone()]))
    }

    /// The list has room for a few, and the poll itself counts those whom it doesn't show.
    fn count_who_had_memory(&self, listed: &Listed<'_>, taken: &mut DerivedParticipants) {
        let Some(queue) = &self.queue else { return };
        let having = self.candidates.iter().filter_map(|one| Some((one.row?, one.part.as_ref()?.memory()?)));
        let (listed, left_out): (Vec<_>, Vec<_>) = having.partition(|(row, _)| listed.requests.contains_key(&row.key));
        let reservations = |some: Vec<(_, _)>| some.into_iter().map(|(_, had)| had).collect::<Vec<_>>();
        let having = Having {
            when: DerivedWhen::look(self.seen.at),
            awaited: queue,
            listed: reservations(listed),
            left_out: reservations(left_out),
            gap: self.seen.query_memory,
        };
        having.count_in(taken);
    }

    fn participant(&self, one: &Candidate<'_, RequestPoint<N, L>>) -> Option<Result<DerivedParticipant>> {
        let roles = one.roles.iter().copied();
        let Some(row) = one.row else {
            let party = Some(DerivedActor::WaitOwner(one.party.clone()));
            let mut named = DerivedParticipant::new(party, DerivedWhen::look(self.seen.at), roles);
            named.unseen.clone_from(&one.unseen);
            // They all name the same session, so the first of them is enough to look it up.
            named.evidence = one.named_by.iter().take(1).map(|&reference| reference.clone()).collect();
            return self.with_what_its_requests_share(named, one).map(Ok);
        };
        let receipt = (*self.seen.receipts.get(&row.key)?).clone();
        let (shown, text_from) = self.seen.with_text(row);
        let mut participant =
            DerivedParticipant::from_activity(&shown, roles, self.seen.at, one.waits, receipt.clone());
        for (statement, read) in participant.statements.iter_mut().zip(text_from) {
            statement.text_came_from(read);
        }
        match &one.part {
            Some(Part::WroteLog) => {
                let alone = row.session_context.transaction_log().is_some_and(|log| log.of_current_statement);
                let why =
                    if alone { DerivedStatementSupport::WritesLogAlone } else { DerivedStatementSupport::WritesLog };
                for known in participant.statements.iter_mut().filter(|known| known.statement().is_known()) {
                    may_be_responsible(known, why.clone(), &DerivedWhen::look(self.seen.at));
                }
            }
            Some(Part::HadMemory(had)) => participant = had.show_on(participant),
            None => {}
        }
        for transaction in participant.sightings.iter_mut().filter_map(|sighting| sighting.transaction.as_mut()) {
            transaction.id = row.open_transaction().map(str::to_owned);
            transaction.began = transaction_start(row, self.classifier.start_times_round_to_ms());
        }
        let shown = match self.seen.answers.lock_of(row) {
            Some((answer, read)) => with_lock(participant, answer, read.capture, &receipt),
            None => self.with_the_lock_of_its_transaction(participant, one, &shown, &receipt),
        };
        Some(shown.map(|participant| self.with_what_its_text_leaves_open(participant, one)))
    }

    /// If the statement took a lock that its text doesn't show, the answer says how that can be.
    fn with_what_its_text_leaves_open(
        &self,
        mut participant: DerivedParticipant,
        one: &Candidate<'_, RequestPoint<N, L>>,
    ) -> DerivedParticipant {
        let took_a_lock = |why: &DerivedStatementSupport| {
            use DerivedStatementSupport::{InLastRequest, InRequest, OwnTransaction};
            matches!(why, InRequest | InLastRequest { .. } | OwnTransaction)
        };
        let tables = self.locked_tables(one);
        for known in &mut participant.statements {
            let took_it = match known {
                DerivedParticipantStatement::Responsible { .. } => true,
                DerivedParticipantStatement::Supported { support, .. } => {
                    support.iter().any(|reason| took_a_lock(&reason.why))
                }
                _ => false,
            };
            let inner = match &known.statement().sql {
                DefinitionPayload::Available { text, is_cut: false, .. } if took_it => {
                    inner_lock::of(text, tables.iter().map(String::as_str))
                }
                _ => None,
            };
            if let Some(inner) = inner {
                known.took_the_lock_inside(inner);
            }
        }
        participant
    }

    /// The tables for whose locks others wait behind it, as far as the server names them.
    fn locked_tables(&self, one: &Candidate<'_, RequestPoint<N, L>>) -> Vec<String> {
        let behind = self.groups.iter().flat_map(|group| &group.edges).filter(|edge| edge.owner == Some(&one.party));
        let waits = behind.filter(|edge| waits_for_lock(edge.waiter)).filter_map(|edge| edge.waiter.wait.as_ref());
        let mut tables = BTreeSet::new();
        for wait in waits {
            tables.extend(wait.resources.iter().flatten().filter_map(|lock| lock.object.clone()));
            let objects =
                wait.identified_resources.iter().filter_map(|resource| self.seen.answers.object_behind(resource));
            let is_table = |object: &&LockedObject| matches!(object.kind, None | Some(DerivedObjectKind::Table));
            tables.extend(objects.filter(is_table).map(|object| object.name.clone()));
        }
        tables.into_iter().collect()
    }

    /// If its transaction began with its request, this look itself shows that nothing before that request took the lock.
    fn with_the_lock_of_its_transaction(
        &self,
        participant: DerivedParticipant,
        one: &Candidate<'_, RequestPoint<N, L>>,
        row: &RequestPoint<N, L>,
        receipt: &DiagnosticEvidenceRef,
    ) -> Result<DerivedParticipant> {
        let mut behind =
            self.groups.iter().flat_map(|group| &group.edges).filter(|edge| edge.owner == Some(&one.party));
        let is_end = one.waiters > 0 && one.waits == Some(false);
        let took_it = |waiter: &RequestPoint<N, L>| {
            waits_for_lock(waiter) && waiter.wait.as_ref().is_some_and(|wait| took_the_lock(wait, row, self.classifier))
        };
        if !is_end || !behind.all(|edge| took_it(edge.waiter)) {
            return Ok(participant);
        }
        let own = participant.own_look();
        let basis = DerivedLockBasis::ConcludedFromTransaction;
        if row.idle {
            return Ok(
                participant.supported_by_its_last_request(own, &DerivedStatementSupport::InLastRequest { basis })
            );
        }
        let is_one = match &row.statement {
            DefinitionPayload::Available { text, is_cut, .. } => !is_cut && self.classifier.is_one_statement(text),
            DefinitionPayload::Unavailable { .. } => false,
        };
        if !is_one {
            return Ok(participant.supported_in(own, &DerivedStatementSupport::InRequest));
        }
        let proof = DerivedStatementProof::StatementTransaction { basis };
        participant.responsible(&own, &proof, std::slice::from_ref(receipt))
    }

    /// A session that ran several requests at once shows none of their statements, because nobody knows which one the
    /// others waited for. Its client and what it did as a whole are known. A request that waited itself is listed too.
    fn with_what_its_requests_share(
        &self,
        mut named: DerivedParticipant,
        one: &Candidate<'_, RequestPoint<N, L>>,
    ) -> Option<DerivedParticipant> {
        let Some(first) = one.requests.first() else { return Some(named) };
        let receipt = (*self.seen.receipts.get(&first.key)?).clone();
        if one.waits != Some(true) {
            let all_wait = one.requests.iter().all(|row| row.request_wait().is_some());
            let state = if all_wait { DerivedSessionState::Waiting } else { DerivedSessionState::Running };
            let seen = DerivedSighting::new(self.seen.at, one.waits, receipt.clone());
            named.sightings.push(DerivedSighting { state: Some(state), ..seen });
        }
        let client = first.client.clone().filter(|_| one.requests.iter().all(|row| row.client == first.client));
        Some(named.reported_by(client, receipt))
    }

    fn connect(&self, listed: &Listed<'_>, taken: &mut DerivedParticipants) -> Result<()> {
        for edge in self.groups.iter().flat_map(|group| &group.edges) {
            let Some(owner) = edge.owner else { continue };
            let blocker = match owner {
                ActivityWaitOwner::Unknown { native_id, reason } => {
                    Some(DerivedWaitBlocker::Unknown { native_id: native_id.clone(), reason: *reason })
                }
                known => listed.blockers.get(known).map(|id| DerivedWaitBlocker::Participant { id: id.clone() }),
            };
            let waiter = listed.requests.get(&edge.waiter.key);
            let receipt = self.seen.receipts.get(&edge.waiter.key);
            match (waiter, blocker, receipt) {
                (Some(waiter), Some(blocker), Some(&receipt)) if taken.edges.len() < MAX_WAIT_EDGES => {
                    let edge = self.edge(edge.waiter, waiter.clone(), blocker, receipt.clone());
                    taken.connect(self.with_lock_of(owner, edge))?;
                }
                _ => taken.omitted_edges = taken.omitted_edges.saturating_add(1),
            }
        }
        Ok(())
    }

    fn edge(
        &self,
        row: &RequestPoint<N, L>,
        waiter: String,
        blocker: DerivedWaitBlocker,
        receipt: DiagnosticEvidenceRef,
    ) -> DerivedWaitEdge {
        let wait = row.wait.as_ref();
        let locks = wait.and_then(|wait| wait.resources.as_deref()).unwrap_or_default();
        let lock = if let [only] = locks { Some(only) } else { None };
        let resource = match wait.map(|wait| wait.identified_resources.as_slice()) {
            Some([only]) => Some(DerivedWaitResource::Identified { resource: only.clone() }),
            _ => lock.and_then(|lock| lock.resource.clone()).map(|lock| DerivedWaitResource::Lock { lock }),
        };
        DerivedWaitEdge {
            waiter,
            blocker,
            observed_at: self.seen.at.into(),
            wait_type: wait.and_then(|wait| wait.native_type.clone()),
            mode: lock.and_then(|lock| lock.mode.clone()),
            held_mode: None,
            resource,
            object: lock.and_then(|lock| lock.object.clone()),
            index: lock.and_then(|lock| lock.index.clone()),
            object_kind: None,
            being_changed: None,
            elapsed_ms: wait.and_then(|wait| wait.elapsed_ms),
            basis: match row.blocking_status {
                ActivityBlockingStatus::Concluded => DerivedWaitBasis::Concluded,
                ActivityBlockingStatus::OnlyCandidate => DerivedWaitBasis::OnlyCandidate,
                ActivityBlockingStatus::Known | ActivityBlockingStatus::Unknown => DerivedWaitBasis::EngineReported,
            },
            evidence: vec![receipt],
        }
    }

    /// The follow-up asked what the lock is on and how the one in front of it held it. A session in between holds nothing:
    /// it only came first.
    fn with_lock_of(&self, owner: &ActivityWaitOwner, mut edge: DerivedWaitEdge) -> DerivedWaitEdge {
        let Some(DerivedWaitResource::Identified { resource }) = &edge.resource else { return edge };
        let answers = self.seen.answers;
        let blocker = self.candidates.iter().find(|one| one.party == *owner && one.waiters > 0);
        let held = blocker.and_then(|one| answers.held_by(one.row?, resource)?.mode.as_ref());
        if let Some(object) = answers.object_behind(resource).filter(|_| edge.object.is_none()) {
            edge.object = Some(object.name.clone());
            edge.index = object.index.clone();
            edge.object_kind = object.kind;
        }
        edge.being_changed = held.map(|mode| mode.changes_object);
        edge.held_mode = held.map(|mode| mode.native.clone());
        edge
    }

    /// What several requests waited for at once. All of them count, listed or not.
    fn share(&self, taken: &mut DerivedParticipants) -> Result<()> {
        let mut shared: Vec<(&ObservedWaitResource, Vec<&RequestPoint<N, L>>)> = Vec::new();
        for row in self.candidates.iter().filter_map(|one| one.row) {
            for resource in row.wait.iter().flat_map(|wait| &wait.identified_resources) {
                match shared.iter_mut().find(|(known, _)| *known == resource) {
                    Some((_, rows)) => rows.push(row),
                    None => shared.push((resource, vec![row])),
                }
            }
        }
        let answers = self.seen.answers;
        shared.retain(|(_, rows)| rows.len() > 1);
        shared.sort_by_key(|(resource, rows)| (Reverse(rows.len()), &resource.native.id));
        let resources = shared.into_iter().map(|(resource, rows)| (Contended::Resource(resource.clone()), rows));
        let shared: Vec<_> = self.of_the_client().into_iter().chain(resources).collect();
        if let Some(only_counted) = self.only_counted() {
            taken.share(only_counted)?;
        }
        taken.omitted_shared_waits = count(shared.len().saturating_sub(MAX_SHARED_WAITS));
        for (waited_for, rows) in shared.into_iter().take(MAX_SHARED_WAITS) {
            let mut by_type: BTreeMap<&str, u32> = BTreeMap::new();
            for wait_type in rows.iter().filter_map(|row| row.wait.as_ref()?.native_type.as_deref()) {
                *by_type.entry(wait_type).or_default() += 1;
            }
            if by_type.is_empty() {
                continue;
            }
            let resource = waited_for.resource();
            // A server can start the wait for a client again and again, so its time says nothing.
            let longest = resource.and_then(|_| rows.iter().max_by_key(|row| waited_ms(row)));
            let evidence =
                longest.or(rows.first()).and_then(|row| self.seen.receipts.get(&row.key)).map(|&one| one.clone());
            let counted = |(wait_type, waiters): (&str, u32)| DerivedWaitCount { wait_type: wait_type.into(), waiters };
            let object = resource.and_then(|resource| answers.object_behind(resource));
            taken.share(DerivedSharedWait {
                observed_at: self.seen.at.into(),
                object: object.map(|object| object.name.clone()),
                object_seen_at: object.map(|object| object.seen_at.clone()),
                object_kind: object.and_then(|object| object.kind),
                being_changed: resource.and_then(|resource| answers.is_being_changed(resource)),
                by_type: by_type.into_iter().map(counted).collect(),
                longest_ms: longest.and_then(|row| waited_ms(row)),
                evidence: evidence.into_iter().collect(),
                waited_for,
            })?;
        }
        Ok(())
    }

    /// Those whom the server only counted. The request that stands for them says so.
    fn only_counted(&self) -> Option<DerivedSharedWait> {
        let mut rows = self.candidates.iter().filter_map(|one| one.row);
        let (row, unnamed) = rows.find_map(|row| Some((row, row.unnamed_waiters()?)))?;
        let receipt = (*self.seen.receipts.get(&row.key)?).clone();
        Some(DerivedSharedWait {
            observed_at: self.seen.at.into(),
            waited_for: Contended::Unnamed(unnamed.holder),
            object: None,
            object_seen_at: None,
            object_kind: None,
            being_changed: None,
            by_type: vec![DerivedWaitCount { wait_type: "lock".into(), waiters: unnamed.waiters.at_least }],
            longest_ms: unnamed.waiters.longest_ms,
            evidence: vec![receipt],
        })
    }

    /// Everybody whose rows the client of this case doesn't take. One of them is enough to say who the client is.
    fn of_the_client(&self) -> Option<(Contended, Vec<&RequestPoint<N, L>>)> {
        let client = self.contended.filter(|contended| matches!(contended, Contended::Client(_)))?;
        let rows = self.candidates.iter().filter_map(|one| one.row).filter(|row| row.waits_for(client));
        Some((client.clone(), rows.collect::<Vec<_>>())).filter(|(_, rows)| !rows.is_empty())
    }
}

/// A statement counts as responsible only if the server shows that it took the lock. That another one of the same session
/// can have done it is said, and then nobody is blamed for more than being there.
///
/// The server says this after the poll. So the proof names the transaction and the lock, and counts for a wait only where
/// both are the same. It also names the read with the answer, because the row of the poll shows only who was there.
fn with_lock(
    participant: DerivedParticipant,
    answer: &ChainAnswer,
    read: &DiagnosticCaptureRef,
    receipt: &DiagnosticEvidenceRef,
) -> Result<DerivedParticipant> {
    let shown = answer.held.as_ref().map(|held| DerivedRelation {
        transaction: Some(held.transaction.clone()),
        ..DerivedRelation::at(DerivedWhen::look(&held.seen_at)).holding(held.resource.clone()).said_in(read)
    });
    match (&answer.lock, shown) {
        (Some(LockTaker::Unknown { reason }), _) => Ok(participant.unproven_because(reason.clone())),
        (Some(LockTaker::Statement { basis }), Some(shown)) => {
            let proof = DerivedStatementProof::StatementTransaction { basis: *basis };
            participant.responsible(&shown, &proof, std::slice::from_ref(receipt))
        }
        (Some(LockTaker::ProbablyStatement), Some(shown)) => {
            Ok(participant.supported_in(shown, &DerivedStatementSupport::OwnTransaction))
        }
        (Some(LockTaker::LastRequest { basis }), Some(shown)) => {
            let why = DerivedStatementSupport::InLastRequest { basis: *basis };
            Ok(participant.supported_by_its_last_request(shown, &why))
        }
        (Some(LockTaker::LastRequestChangesObject), Some(shown)) => {
            Ok(participant.supported_by_its_last_request(shown, &DerivedStatementSupport::LastRequestChangesObject))
        }
        // Without the lock that it is about, an answer proves nothing.
        (None, _) | (Some(_), None) => Ok(participant),
    }
}

fn count(number: usize) -> u32 {
    u32::try_from(number).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests;
