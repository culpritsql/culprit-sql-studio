//! Who waits for whom in one read, and who is at the end of each chain.
//!
//! The rows of one read are enough for it. It blames nobody: the end of a chain is whoever others wait for and who
//! waits for nobody itself.
use super::last_request::lock_start;
use culprit_model::{
    ActivityKey, ActivityScopeBasis, NativeActivityIdentity, NativeIdentity, OriginalDigest,
    derived_diagnosis::{DerivedUnseen, PreparedTransaction},
    wait_resources::WaitResourceKind,
};
use culprit_protocol::{
    ActivityBlockingStatus, ActivityWaitOwner, TransactionWaitOwner, UnknownWaitOwner,
    activity::{ActivityFrameEntry, ActivityIndex, ActivityLock, ActivityPoint, ActivitySession, CountedWaiters},
    blocking::{BlockingClassifier, SeenQueue, WaitHead, WaitNode, WaitPlace, WaitPosition},
    capture_digest,
};
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// The waits of one read, joined by whom they are for.
pub struct Waits<'a, Row> {
    pub(super) groups: Vec<WaitGroup<'a, Row>>,
    /// The read saw every session and what each of them waited for, so a missing wait is known to be none.
    pub(super) complete: bool,
    pub(super) counts: Counts,
}

/// Which sessions a read has.
#[derive(Clone, Copy)]
pub struct ListedSessions {
    /// Everybody who runs something or has a transaction open.
    pub every_holder: bool,
    /// Those of one node of a cluster. Requests on the other nodes can wait for them.
    pub of_one_node: bool,
}

/// What shows that nobody waits for a session any more.
pub(super) enum Counts {
    /// The list of those who wait. It has the requests of the whole server.
    NotNeeded,
    /// Also the server's count, which covers all nodes. It says so of these sessions, and the read can lack others.
    NobodyWaitsFor(BTreeSet<NativeActivityIdentity>),
    /// The count alone. The read has one for every session that others can wait for.
    OfEverybody,
}

/// Everybody who is connected by waits: each waits for another one of them, or is waited for, or waits for the same lock
/// as another one. A request that waits for somebody unknown can be a group of its own.
pub(super) struct WaitGroup<'a, Row> {
    pub(super) nodes: Vec<WaitNode<'a, Row>>,
    pub(super) edges: Vec<WaitEdge<'a, Row>>,
    /// The waiting requests of this database, whoever waited longest first. The others are only context.
    pub(super) affected: Vec<&'a Row>,
    /// The request that stands for those who wait, if the server only counted them. It's the only one then.
    pub(super) stands_for_all: Option<&'a Row>,
}

pub(super) struct WaitEdge<'a, Row> {
    pub(super) party: ActivityWaitOwner,
    pub(super) waiter: &'a Row,
    /// `None` if the server didn't say for whom. It can also say that it doesn't know.
    pub(super) owner: Option<&'a ActivityWaitOwner>,
}

impl<'a, S: ActivitySession, L: ActivityLock> Waits<'a, ActivityPoint<S, L>> {
    /// Those who wait for a lock, as far as somebody of this database does or is what they wait for. `sees_every_waiter`
    /// says that the read left none of them out.
    pub fn for_locks(index: &ActivityIndex<'a, ActivityPoint<S, L>>, sees_every_waiter: bool) -> Self {
        let known = |row: &ActivityPoint<S, L>| {
            row.key.request.is_none()
                || row.blocking_status != ActivityBlockingStatus::Unknown
                    && index.has_session_generation_authority(&row.key.session)
        };
        let mut groups = groups(index, sees_every_waiter, waits_for_lock);
        groups.extend(index.by_key().values().find_map(|row| WaitGroup::of_unnamed(index, row)));
        groups.retain(|group| group.shown_by().is_some());
        let complete = sees_every_waiter && index.by_key().values().all(|row| known(row));
        Self { groups, complete, counts: Counts::NotNeeded }
    }

    /// Also use how many wait for each session, if the server has counted that. If everybody whom others can wait for has a
    /// count, nobody waits for a session that the read doesn't have.
    pub fn with_counts(self, index: &ActivityIndex<'a, ActivityPoint<S, L>>, listed: ListedSessions) -> Self {
        let counted = || index.by_key().values().map(|row| (row, row.counted_waiters()));
        let counts = if listed.every_holder && counted().all(|(_, waiters)| waiters.is_some()) {
            Counts::OfEverybody
        } else if listed.of_one_node || counted().any(|(_, waiters)| waiters.is_some()) {
            let nobody = counted().filter(|(_, waiters)| waiters.is_some_and(|waiters| waiters.at_least == 0));
            Counts::NobodyWaitsFor(nobody.map(|(row, _)| row.key.session.clone()).collect())
        } else {
            Counts::NotNeeded
        };
        Self { counts, ..self }
    }

    /// Everybody whom somebody else kept waiting, for a lock or for something else.
    pub fn for_anything(index: &ActivityIndex<'a, ActivityPoint<S, L>>, sees_every_waiter: bool) -> Self {
        let waits = |row: &ActivityPoint<S, L>| waits_for_lock(row) || others(row).next().is_some();
        Self { groups: groups(index, sees_every_waiter, waits), complete: sees_every_waiter, counts: Counts::NotNeeded }
    }

    /// Where this request or session stands. A session that neither waits nor is waited for has no place.
    pub fn place(
        &self,
        key: &ActivityKey,
        classifier: &(impl BlockingClassifier + ?Sized),
    ) -> WaitPlace<'a, ActivityPoint<S, L>> {
        let party = session_party(&key.session);
        let Some(group) = self.groups.iter().find(|group| group.node(&party).is_some()) else {
            return WaitPlace::default();
        };
        let own = |edge: &&WaitEdge<'a, ActivityPoint<S, L>>| edge.waiter.key == *key;
        let named = group.edges.iter().filter(own).filter_map(|edge| edge.owner).find(|owner| owner.is_blocker());
        let blocker = named.and_then(|owner| group.node(owner)).cloned();
        let behind = blocker.as_ref().and_then(|blocker| group.only_owner(&blocker.party)).cloned();
        let root = group.only_end(&party).cloned();
        let queue = root.as_ref().map(|root| group.queue(&root.party)).unwrap_or_default();
        let waited = |edge: &&WaitEdge<'a, ActivityPoint<S, L>>| {
            queue.contains(&edge.party) && edge.owner.is_some_and(ActivityWaitOwner::is_blocker)
        };
        let timed = group.edges.iter().filter(waited).filter_map(|edge| Some((waited_ms(edge.waiter)?, edge.waiter)));
        let longest = timed.max_by_key(|(elapsed, _)| *elapsed).map(|(_, row)| row);
        let waiting = || group.edges.iter().map(|edge| edge.waiter);
        let lock_start =
            root.as_ref().and_then(WaitNode::row).and_then(|holder| lock_start(waiting(), holder, classifier));
        let counted = root.as_ref().map_or(0, |root| root.waiters);
        WaitPlace { blocker, behind, waiters: queue.len().max(counted) as u32, longest, root, lock_start }
    }
}

/// Of the requests that `blocked` selects, the one that waited longest behind each session. It stands for all of them,
/// unless `is_known` says that another one already does.
pub fn longest_of_each<'a, S: ActivitySession, L: ActivityLock>(
    index: &ActivityIndex<'a, ActivityPoint<S, L>>,
    sees_every_waiter: bool,
    blocked: impl Fn(&ActivityPoint<S, L>) -> bool,
    is_known: impl Fn(&ActivityPoint<S, L>) -> bool,
) -> BTreeSet<&'a ActivityKey> {
    let groups = groups(index, sees_every_waiter, blocked);
    let unknown = groups.iter().filter(|group| !group.affected.iter().any(|row| is_known(row)));
    unknown.filter_map(|group| Some(&group.affected.first()?.key)).collect()
}

pub fn waits_for_lock<S, L>(row: &ActivityPoint<S, L>) -> bool {
    row.waiting_on_lock == Some(true)
}

/// Whether a read shows that this request doesn't wait for a lock any more. It can run on, or be over.
pub fn stopped_waiting<S: ActivitySession, L: ActivityLock>(
    index: &ActivityIndex<'_, ActivityPoint<S, L>>,
    sees_every_waiter: bool,
    key: &ActivityKey,
) -> bool {
    let goes_on =
        |row: &&ActivityPoint<S, L>| row.blocking_status == ActivityBlockingStatus::Known && !waits_for_lock(row);
    sees_every_waiter
        && !index.session_generation_is_disqualified(&key.session)
        && index.by_key().get(key).is_none_or(goes_on)
}

/// Joins the requests that `waits` selects with those they wait for.
fn groups<'a, S: ActivitySession, L: ActivityLock>(
    index: &ActivityIndex<'a, ActivityPoint<S, L>>,
    complete: bool,
    waits: impl Fn(&ActivityPoint<S, L>) -> bool,
) -> Vec<WaitGroup<'a, ActivityPoint<S, L>>> {
    let mut parties = Parties::default();
    let mut waiters = Vec::new();
    let mut edges = Vec::new();
    let mut nameless = Vec::new();
    let mut named: BTreeMap<usize, usize> = BTreeMap::new();
    let mut said: BTreeMap<usize, &DerivedUnseen> = BTreeMap::new();
    let mut locks: BTreeMap<AwaitedLock<'_>, usize> = BTreeMap::new();
    for (key, &waiter) in index.by_key() {
        if key.request.is_none() || !index.has_session_generation_authority(&key.session) || !waits(waiter) {
            continue;
        }
        let party = session_party(&key.session);
        let at = parties.number(&party);
        waiters.push((at, waiter));
        // A server can name the owner of a lock to only one of those who wait for it.
        for lock in locks_waited_for(waiter) {
            let first = *locks.entry(lock).or_insert(at);
            parties.join(first, at);
        }
        for owner in others(waiter) {
            // One marker that stands for any prepared transaction doesn't connect those who wait for one. Markers for
            // orphaned transactions and those in recovery do, because the way out is the same for all of them.
            if owner.has_causal_identity() || matches!(owner, ActivityWaitOwner::Session { .. }) {
                let blocker = parties.number(owner);
                parties.join(at, blocker);
                *named.entry(blocker).or_default() += 1;
                if let Some(why) = said_of(owner, waiter) {
                    said.entry(blocker).or_insert(why);
                }
            } else if owner.is_blocker() {
                nameless.push((at, node(index, owner.clone(), false, 1, complete, said_of(owner, waiter))));
            }
            edges.push((at, WaitEdge { party: party.clone(), waiter, owner: Some(owner) }));
        }
        if others(waiter).next().is_none() {
            edges.push((at, WaitEdge { party, waiter, owner: None }));
        }
    }
    // A server can count everybody who waits for a session and name only some of them, or nobody.
    for (key, row) in index.by_key() {
        let is_waited_for = row.counted_waiters().is_some_and(|waiters| waiters.at_least > 0);
        if is_waited_for && index.has_session_generation_authority(&key.session) {
            parties.number(&session_party(&key.session));
        }
    }
    let waiting: BTreeSet<_> = waiters.iter().map(|(at, _)| *at).collect();
    let mut groups: BTreeMap<usize, WaitGroup<'a, ActivityPoint<S, L>>> = BTreeMap::new();
    for (party, at) in std::mem::take(&mut parties.numbers) {
        let group = groups.entry(parties.root(at)).or_insert_with(WaitGroup::empty);
        let behind = named.get(&at).copied().unwrap_or_default();
        group.nodes.push(node(index, party, waiting.contains(&at), behind, complete, said.get(&at).copied()));
    }
    for (at, owner) in nameless {
        let group = groups.entry(parties.root(at)).or_insert_with(WaitGroup::empty);
        match group.nodes.iter_mut().find(|node| node.party == owner.party) {
            Some(marker) => {
                marker.waiters += 1;
                marker.unseen = match (marker.unseen.take(), owner.unseen) {
                    (Some(known), Some(other)) => Some(known.or_better(other)),
                    (known, other) => known.or(other),
                };
            }
            None => group.nodes.push(owner),
        }
    }
    for (at, waiter) in waiters.into_iter().filter(|(_, waiter)| is_own_request(waiter)) {
        groups.entry(parties.root(at)).or_insert_with(WaitGroup::empty).affected.push(waiter);
    }
    for (at, edge) in edges {
        groups.entry(parties.root(at)).or_insert_with(WaitGroup::empty).edges.push(edge);
    }
    for group in groups.values_mut() {
        group.affected.sort_by_key(|row| (Reverse(waited_ms(row)), &row.key));
    }
    groups.into_values().collect()
}

fn node<'a, S: ActivitySession, L: ActivityLock>(
    index: &ActivityIndex<'a, ActivityPoint<S, L>>,
    party: ActivityWaitOwner,
    waits: bool,
    waiters: usize,
    complete: bool,
    said: Option<&DerivedUnseen>,
) -> WaitNode<'a, ActivityPoint<S, L>> {
    let session = party.session();
    let refused = session.as_ref().is_some_and(|session| index.session_generation_is_disqualified(session));
    let seen = session.filter(|_| !refused).and_then(|session| index.by_session().get(&session));
    let rows = seen.cloned().unwrap_or_default();
    let position = if waits {
        WaitPosition::Waits
    } else if party.has_no_session()
        || complete && !rows.is_empty() && rows.iter().all(|row| is_known_to_wait_for_nobody(row))
    {
        WaitPosition::End
    } else {
        WaitPosition::LastKnown
    };
    let counted = counted_for(&rows).map_or(0, |waiters| waiters.at_least as usize);
    let waiters = waiters.max(counted);
    let identity = (!refused && party.has_causal_identity()).then(|| WaitHead {
        owner: party.clone(),
        transaction: rows.iter().find_map(|row| row.open_transaction()).map(str::to_owned),
    });
    let unseen = if rows.is_empty() { unseen(&party, refused, said) } else { None };
    WaitNode { party, rows, unseen, position, waiters, identity }
}

/// What the server told this waiter about somebody whom it named and of whom it has no row.
fn said_of<'a, S: ActivitySession, L>(
    owner: &ActivityWaitOwner,
    waiter: &'a ActivityPoint<S, L>,
) -> Option<&'a DerivedUnseen> {
    match owner {
        ActivityWaitOwner::Session { id, .. } | ActivityWaitOwner::Transaction { native_id: id, .. } => {
            waiter.session_context.unseen_owner(id)
        }
        ActivityWaitOwner::Unknown { .. } => None,
    }
}

/// Why the read has no row of somebody whom others wait for. A server names a session by its number. It adds the login
/// time only if this login may see the session, and then a row can still be missing.
fn unseen(party: &ActivityWaitOwner, refused: bool, said: Option<&DerivedUnseen>) -> Option<DerivedUnseen> {
    match party {
        ActivityWaitOwner::Session { generation: None, .. } => Some(said.cloned().unwrap_or(DerivedUnseen::NotVisible)),
        // Rows that contradict each other about the session don't say that it had none.
        ActivityWaitOwner::Session { .. } => (!refused).then_some(DerivedUnseen::NotListed),
        ActivityWaitOwner::Transaction { owner, .. } => said.cloned().or(match owner {
            TransactionWaitOwner::Active => Some(DerivedUnseen::SessionNotKnown),
            TransactionWaitOwner::Prepared => Some(DerivedUnseen::Prepared(PreparedTransaction::NotAsked)),
            TransactionWaitOwner::Orphaned | TransactionWaitOwner::Recovery => None,
        }),
        ActivityWaitOwner::Unknown { .. } => None,
    }
}

fn counted_for<S: ActivitySession, L>(rows: &[&ActivityPoint<S, L>]) -> Option<CountedWaiters> {
    rows.iter().filter_map(|row| row.counted_waiters()).reduce(CountedWaiters::and)
}

impl<'a, S: ActivitySession, L: ActivityLock> WaitGroup<'a, ActivityPoint<S, L>> {
    /// Those whom the server counted without a word about who they are.
    fn of_unnamed(index: &ActivityIndex<'a, ActivityPoint<S, L>>, row: &'a ActivityPoint<S, L>) -> Option<Self> {
        let stands_for_all = row.unnamed_waiters().is_some()
            && is_own_request(row)
            && index.has_session_generation_authority(&row.key.session);
        stands_for_all.then(|| Self { stands_for_all: Some(row), ..Self::empty() })
    }

    /// The request that waited longest. If the server only counted those who wait, the session that they wait for, or the
    /// request that stands for all of them.
    pub(super) fn shown_by(&self) -> Option<&'a ActivityPoint<S, L>> {
        let is_waited_for = |row: &&ActivityPoint<S, L>| {
            is_of_this_database(row) && row.counted_waiters().is_some_and(|waiters| waiters.at_least > 0)
        };
        let mut waited_for = self.nodes.iter().filter_map(WaitNode::row).filter(is_waited_for);
        self.affected.first().copied().or_else(|| waited_for.next()).or(self.stands_for_all)
    }

    /// How many wait for the one in this group for whom most do. Others can wait for it only behind that one, so the
    /// numbers of two of them are never added up.
    pub(super) fn counted(&self) -> Option<CountedWaiters> {
        let of_a_session = self.nodes.iter().filter_map(|node| counted_for(&node.rows)).reduce(CountedWaiters::and);
        of_a_session.or_else(|| Some(self.stands_for_all?.unnamed_waiters()?.waiters))
    }

    /// How many wait, by the server's count or by the names in the read.
    pub(super) fn waiters(&self) -> usize {
        self.counted().map_or(0, |waiters| waiters.at_least as usize).max(self.affected.len())
    }

    /// What names the lock for which whoever waited longest waits. `None` if the read doesn't say.
    pub(super) fn lock(&self) -> Option<OriginalDigest> {
        self.affected.iter().find_map(|row| locks_waited_for(row).next())?.digest()
    }

    /// Whether nobody knows more about them than about a queue that an earlier read recognized by `lock`.
    pub(super) fn may_still_wait_for(&self, lock: &OriginalDigest) -> bool {
        self.heads().is_empty() && self.lock().is_none_or(|now| now == *lock)
    }

    /// Whether they wait in the same way as a queue that an earlier read recognized by `lock`, while the server said that it
    /// didn't list such locks. This read can know more about them.
    pub(super) fn waits_like(&self, lock: &OriginalDigest) -> bool {
        let waits = self.affected.iter().filter(|row| waits_for_lock(row)).filter_map(|row| row.wait.as_ref());
        let kinds: BTreeSet<_> = waits.filter_map(|wait| wait.native_type.as_deref()).collect();
        kinds.into_iter().any(|kind| AwaitedLock::NotListed(kind).digest().as_ref() == Some(lock))
    }

    /// Whom the chains end with, as far as a later read can recognize them. The one with the most direct waiters comes
    /// first, and of several the one whose transaction has been open longest: when the others end, it is most likely the one
    /// that is left. The order says nothing about who is responsible. Sessions that wait for each other in a circle have none.
    pub(super) fn heads(&self) -> Vec<&WaitHead> {
        let open_for =
            |node: &WaitNode<'_, ActivityPoint<S, L>>| node.rows.iter().filter_map(|row| row.transaction_age_ms).max();
        let mut ends: Vec<_> = self.ends().filter(|node| node.identity.is_some()).collect();
        ends.sort_by_key(|node| (Reverse(node.waiters), Reverse(open_for(node))));
        ends.into_iter().filter_map(|node| node.identity.as_ref()).collect()
    }

    /// Whom they wait for. `None` if the read doesn't say, or if they wait for each other.
    pub(super) fn known_head(&self) -> Option<WaitHead> {
        self.heads().first().copied().cloned().or_else(|| self.out_of_sight())
    }

    /// Whether the read says nothing by which somebody else could be recognized who waits for the same.
    pub(super) fn is_about_one_waiter(&self) -> bool {
        self.known_head().is_none() && self.recognized_by(None).is_none()
    }

    /// What a later read can recognize a case without a head by. `known` is what the reads before this one found out.
    pub(super) fn recognized_by(&self, known: Option<&SeenQueue>) -> Option<SeenQueue> {
        let named = known.and_then(|known| known.head.clone());
        let head = named.or_else(|| self.known_head());
        // The server can name the lock in one read and only count those who wait in the next one.
        let lock_digest = self.lock().or_else(|| known.and_then(|known| known.lock_digest.clone()));
        let only_counted = head.is_none() && lock_digest.is_none();
        let is_counted = self.stands_for_all.is_some() || known.is_some_and(|known| known.only_counted);
        (!only_counted || is_counted).then_some(SeenQueue { head, lock_digest, only_counted })
    }
}

impl<'a, Row> WaitGroup<'a, Row> {
    fn empty() -> Self {
        Self { nodes: Vec::new(), edges: Vec::new(), affected: Vec::new(), stands_for_all: None }
    }

    pub(super) fn node(&self, party: &ActivityWaitOwner) -> Option<&WaitNode<'a, Row>> {
        self.nodes.iter().find(|node| node.party == *party)
    }

    fn ends(&self) -> impl Iterator<Item = &WaitNode<'a, Row>> {
        self.nodes.iter().filter(|node| node.position != WaitPosition::Waits)
    }

    /// The session at the end of which the server said only the number. The one with the most direct waiters counts.
    pub(super) fn out_of_sight(&self) -> Option<WaitHead> {
        let ends = self.ends().filter(|node| node.identity.is_none());
        let heads = ends.map(|node| (node.waiters, WaitHead { owner: node.party.clone(), transaction: None }));
        heads.filter(|(_, head)| head.number().is_some()).max_by_key(|(waiters, _)| *waiters).map(|(_, head)| head)
    }

    /// Everybody whom others in this group wait for. They can wait too.
    pub(super) fn blockers(&self) -> impl Iterator<Item = &WaitHead> {
        self.nodes.iter().filter(|node| node.waiters > 0).filter_map(|node| node.identity.as_ref())
    }

    /// Whether somebody in this group may wait for `head`, directly or behind others. Only chains that are known to end
    /// with others exclude it.
    pub(super) fn may_wait_for(&self, head: &WaitHead) -> bool {
        self.blockers().any(|now| is_still(head, now))
            || self.edges.iter().any(|edge| !edge.owner.is_some_and(ActivityWaitOwner::is_blocker))
            || self.ends().any(|node| node.position == WaitPosition::LastKnown && node.party != head.owner)
    }

    fn owners(&self, party: &ActivityWaitOwner) -> impl Iterator<Item = Option<&'a ActivityWaitOwner>> {
        self.edges.iter().filter(move |edge| edge.party == *party).map(|edge| edge.owner)
    }

    fn only_owner(&self, party: &ActivityWaitOwner) -> Option<&'a ActivityWaitOwner> {
        let first = self.owners(party).next()??;
        (first.is_blocker() && self.owners(party).all(|owner| owner == Some(first))).then_some(first)
    }

    /// The one at which every chain ends that begins with `party`. There is none if two of them end elsewhere, if they
    /// run in a circle, or if the server didn't say for whom somebody waited.
    fn only_end(&self, party: &ActivityWaitOwner) -> Option<&WaitNode<'a, Row>> {
        let mut seen = BTreeSet::from([party.clone()]);
        let mut open = vec![party.clone()];
        let mut end = None;
        while let Some(party) = open.pop() {
            let node = self.node(&party)?;
            if node.position != WaitPosition::Waits && end.replace(node).is_some() {
                return None;
            }
            for owner in self.owners(&party) {
                let owner = owner.filter(|owner| owner.is_blocker())?;
                if seen.insert(owner.clone()) {
                    open.push(owner.clone());
                }
            }
        }
        end
    }

    /// Everybody who waits for `party`, directly or behind others.
    fn queue(&self, party: &ActivityWaitOwner) -> BTreeSet<ActivityWaitOwner> {
        let mut queue = BTreeSet::new();
        let mut open = vec![party];
        while let Some(blocker) = open.pop() {
            for edge in self.edges.iter().filter(|edge| edge.owner == Some(blocker) && edge.party != *party) {
                if queue.insert(edge.party.clone()) {
                    open.push(&edge.party);
                }
            }
        }
        queue
    }
}

/// Whether a later read saw the same one. A session that began another transaction since is another one, because it
/// released what the others waited for. A transaction that a read didn't see is no proof that it changed.
pub(super) fn is_still(before: &WaitHead, now: &WaitHead) -> bool {
    before.owner == now.owner
        && before.transaction.as_ref().zip(now.transaction.as_ref()).is_none_or(|(before, now)| before == now)
}

/// What tells those who wait for the same lock from those who wait for another one.
#[derive(Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
enum AwaitedLock<'r> {
    Named(&'r NativeIdentity),
    /// The server says that it doesn't list locks of this kind, so nobody can tell two of them apart. This is what it calls
    /// such a wait.
    NotListed(&'r str),
}

impl AwaitedLock<'_> {
    /// What a later read compares.
    fn digest(self) -> Option<OriginalDigest> {
        capture_digest(&("lock-waited-for-v1", self)).ok().map(OriginalDigest::from)
    }
}

fn locks_waited_for<S, L>(row: &ActivityPoint<S, L>) -> impl Iterator<Item = AwaitedLock<'_>> {
    let wait = row.wait.as_ref().filter(|_| waits_for_lock(row));
    let named = move || {
        let resources = wait.into_iter().flat_map(|wait| &wait.identified_resources);
        resources
            .filter(|resource| resource.kind == WaitResourceKind::DataLock)
            .map(|lock| AwaitedLock::Named(&lock.native))
    };
    let is_not_listed = |owner: &ActivityWaitOwner| {
        matches!(owner, ActivityWaitOwner::Unknown { reason: UnknownWaitOwner::NotListed, .. })
    };
    let not_listed = wait.filter(|wait| named().next().is_none() && wait.owners.iter().any(is_not_listed));
    named().chain(not_listed.and_then(|wait| wait.native_type.as_deref()).map(AwaitedLock::NotListed))
}

pub(crate) fn waited_ms<S, L>(row: &ActivityPoint<S, L>) -> Option<culprit_model::Counter> {
    row.wait.as_ref()?.elapsed_ms
}

/// Whom a request waits for, apart from itself: a server also names a session as its own blocker when the threads of one
/// request wait for each other.
fn others<S: ActivitySession, L: ActivityLock>(row: &ActivityPoint<S, L>) -> impl Iterator<Item = &ActivityWaitOwner> {
    let own =
        |owner: &ActivityWaitOwner| matches!(owner, ActivityWaitOwner::Session { id, .. } if *id == row.key.session.id);
    row.blocking_owners().iter().filter(move |owner| !own(owner))
}

pub(super) fn session_party(session: &culprit_model::NativeActivityIdentity) -> ActivityWaitOwner {
    ActivityWaitOwner::Session { id: session.id.clone(), generation: Some(session.generation.clone()) }
}

/// A session of another database, or one that is only here because others wait for it, isn't affected itself.
pub(super) fn is_own_request<S, L>(row: &ActivityPoint<S, L>) -> bool {
    row.key.request.is_some() && is_of_this_database(row)
}

fn is_of_this_database<S, L>(row: &ActivityPoint<S, L>) -> bool {
    !matches!(row.scope, ActivityScopeBasis::OtherDatabase | ActivityScopeBasis::BlockingReference)
}

fn is_known_to_wait_for_nobody<S: ActivitySession, L: ActivityLock>(row: &ActivityPoint<S, L>) -> bool {
    // Only a statement waits, so a session that runs none has nobody to wait for, whatever the read says about it.
    let is_told = row.idle || row.blocking_status == ActivityBlockingStatus::Known && row.key.request.is_some();
    is_told && !waits_for_lock(row) && others(row).next().is_none()
}

/// Numbers everybody, and remembers who belongs together.
#[derive(Default)]
struct Parties {
    numbers: BTreeMap<ActivityWaitOwner, usize>,
    parents: Vec<usize>,
}

impl Parties {
    fn number(&mut self, party: &ActivityWaitOwner) -> usize {
        if let Some(at) = self.numbers.get(party) {
            return *at;
        }
        let at = self.parents.len();
        self.parents.push(at);
        self.numbers.insert(party.clone(), at);
        at
    }

    fn root(&mut self, mut at: usize) -> usize {
        while self.parents[at] != at {
            self.parents[at] = self.parents[self.parents[at]];
            at = self.parents[at];
        }
        at
    }

    fn join(&mut self, one: usize, other: usize) {
        let (one, other) = (self.root(one), self.root(other));
        self.parents[one.max(other)] = one.min(other);
    }
}

#[cfg(test)]
mod tests;
