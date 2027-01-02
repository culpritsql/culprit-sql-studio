//! Pair exact native edges with both selected native session points. What an owner runs or ran last is context: any
//! statement of its transaction can have taken the lock.
use super::*;
use crate::metadata_locks::MysqlMetadataLockPoint;
use crate::reads::native::locks::selected::{self, Edge, Proof};
use crate::{
    innodb_transactions::{LOCK_WAIT, gaps::ListGap},
    lock_capture::{LiveLockWait, RowLockList},
};
use culprit_model::{NativeActivityIdentity, wait_resources::ObservedWaitResource};
use culprit_protocol::activity::{ActivityBlockingStatus, ActivityWaitOwner};
use culprit_protocol::activity::{ActivityWait, LockWait, bounded_context_for};
use std::collections::BTreeSet;

pub(super) struct Roster {
    edges: Vec<Edge>,
    limited: bool,
    /// Who may be in the way as well. The server's list doesn't say.
    unclear: Vec<Edge>,
    /// Whether somebody is in the way whom the server doesn't name.
    unnamed: bool,
    has_row_wait: bool,
    gap: Option<ListGap>,
    /// Whether the question had no room to ask who else is in the way.
    cut_short: bool,
    /// The threads whose own statement said which lock they wait for.
    by_name: BTreeSet<u64>,
    /// So many transactions are in front too and have no edge here.
    left_out: u64,
}
/// What the server can say about who has a metadata lock.
#[derive(Clone, Copy)]
pub(super) struct Record<'a> {
    /// Whether it lists them. A lock that somebody took before the list was turned on is missing there.
    is_list: bool,
    /// Whether the request itself waits in `GET_LOCK()`. Only those locks have a name, and the server says who has the one
    /// with a certain name.
    root_in_get_lock: bool,
    grammar: &'a culprit_model::GrammarProfile,
}
impl<'a> Record<'a> {
    pub fn of(is_list: bool, root: &participants::Frame, grammar: &'a culprit_model::GrammarProfile) -> Self {
        let root_in_get_lock = root.rows.iter().any(|row| crate::activity::waits_for_the_application(&row.state));
        Self { is_list, root_in_get_lock, grammar }
    }
}
/// Paired selected native edge rosters retain their original acquisition order.
pub(super) struct RosterPair {
    pub before: Roster,
    pub after: Roster,
    /// Whether the second look can have seen something that the first one didn't.
    pub looked_twice: bool,
}
pub(super) struct Participants {
    pub ids: Vec<u64>,
    pub limited: bool,
}
impl Roster {
    pub fn participants(&self, focus: RequestOrigin<'_>, cap: u32) -> Result<Participants> {
        let root = session_id(&focus.actor.session.id)?;
        let mut ids = BTreeSet::from([root]);
        let sessions = self.edges.iter().filter_map(Edge::session_in_front);
        let owners = sessions.map(|(id, _)| id).collect::<BTreeSet<_>>();
        let limited = owners.len().saturating_add(1) > cap as usize;
        ids.extend(owners.into_iter().take(cap.saturating_sub(1) as usize));
        Ok(Participants { ids: ids.into_iter().collect(), limited })
    }
    fn add(&mut self, answer: selected::Edges, asked: &[u64]) -> Result<()> {
        self.limited |= answer.limited;
        self.unnamed |= answer.unnamed;
        self.has_row_wait |= answer.has_row_wait;
        self.gap = self.gap.or(answer.gap);
        self.left_out += answer.left_out;
        let proofs = selected::proofs(&answer.edges.iter().map(Edge::front).collect::<Vec<_>>());
        for (mut edge, proof) in answer.edges.into_iter().zip(proofs) {
            if !asked.contains(&edge.waiter_thread) {
                return Err(native::invalid());
            }
            // Whoever is missing in a list that was cut short can be the one as well.
            edge.proof = if answer.limited && proof == Proof::OnlyCandidate { Proof::Unclear } else { proof };
            let known = if edge.proof == Proof::Unclear { &mut self.unclear } else { &mut self.edges };
            if !known.iter().any(|known| known.same_point(&edge)) {
                known.push(edge);
            }
        }
        Ok(())
    }
    /// Whether there is room for these queries beside those that the question can't do without.
    fn has_room(&mut self, reader: &impl QueryRead, queries: u32, kept: u32) -> bool {
        let fits = reader.queries_left() >= kept.saturating_add(queries);
        self.cut_short |= !fits;
        self.limited |= !fits;
        fits
    }
    pub fn cut_short(&self) -> bool {
        self.cut_short
    }
    fn waiting_owners(&self) -> BTreeSet<u64> {
        self.edges.iter().filter(|edge| edge.owner_waits).filter_map(|edge| edge.owner_thread).collect()
    }
    /// Who waits in `GET_LOCK()` without a listed holder.
    fn unlisted_in_get_lock(&self, root: Option<u64>) -> Vec<u64> {
        let owners = self.edges.iter().filter(|edge| edge.owner_in_get_lock).filter_map(|edge| edge.owner_thread);
        let mut threads: BTreeSet<_> = owners.chain(root).collect();
        for edge in self.edges.iter().filter(|edge| edge.proof == Proof::Listed) {
            threads.remove(&edge.waiter_thread);
        }
        threads.into_iter().collect()
    }
    /// Whether somebody may be in the way whom these edges don't name.
    pub fn unclear(&self) -> bool {
        self.unclear.iter().any(|edge| !self.edges.iter().any(|named| named.owner() == edge.owner()))
    }
    /// Whether the server listed nobody, and nothing is missing in its answer.
    pub fn lists_nobody(&self) -> bool {
        self.edges.is_empty() && self.unclear.is_empty() && !self.limited
    }
    /// Whether the server listed a lock that is in the way, and not who has it.
    pub fn unnamed(&self) -> bool {
        self.unnamed
    }
    /// Whether InnoDB's list of the transactions wasn't whole when these edges were read.
    pub fn gap(&self) -> Option<ListGap> {
        self.gap
    }
    pub fn left_out(&self) -> u64 {
        self.left_out
    }
    /// Whether one of the edges has somebody with the lock, and not only somebody whose request comes first.
    pub fn names_a_holder(&self) -> bool {
        self.edges.iter().any(|edge| !edge.owner_waits_for_a_row)
    }
    fn same_edges(&self, other: &Self) -> bool {
        self.edges.len() == other.edges.len()
            && self.edges.iter().all(|edge| other.edges.iter().any(|next| edge.same_point(next)))
    }
}
pub(super) async fn read<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    focus: RequestOrigin<'_>,
    cap: u32,
    record: Record<'_>,
    kept: u32,
) -> Result<Roster> {
    let root = session_id(&focus.actor.session.id)?;
    let thread = native_thread(focus)?;
    let limit = super::edge_limit(cap);
    let mut roster = Roster {
        edges: Vec::new(),
        limited: false,
        cut_short: false,
        by_name: BTreeSet::new(),
        unclear: Vec::new(),
        unnamed: false,
        has_row_wait: false,
        gap: None,
        left_out: 0,
    };
    roster.add(selected::rows(reader, meta, root, limit).await?, &[thread])?;
    if record.is_list {
        roster.add(selected::metadata(reader, meta, &[thread], limit).await?, &[thread])?;
        // Whoever is in front of this request and waits as well says who is at the head.
        let threads = Vec::from_iter(roster.waiting_owners());
        if !threads.is_empty() && roster.has_room(reader, super::ONE_READ, kept) {
            roster.add(selected::metadata(reader, meta, &threads, limit).await?, &threads)?;
        }
    }
    let threads = roster.unlisted_in_get_lock(record.root_in_get_lock.then_some(thread));
    if !threads.is_empty() && roster.has_room(reader, 2 * super::ONE_READ, kept) {
        let answer = selected::by_name(reader, meta, &threads, record.grammar).await?;
        roster.by_name = answer.edges.iter().map(|edge| edge.waiter_thread).collect();
        roster.add(answer, &threads)?;
    }
    Ok(roster)
}
/// The second look, after the sessions were read. In InnoDB's copy, a lock on a row that somebody let go since the first
/// look would still be there. So where the locks come from that copy, this waits for a new one first.
pub(super) async fn read_again<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    focus: RequestOrigin<'_>,
    cap: u32,
    record: Record<'_>,
    before: Roster,
    kept: u32,
) -> Result<RosterPair> {
    let list = RowLockList::of(meta.connection.flavor, &meta.connection.version);
    let looked_twice = !before.has_row_wait || !list.is_a_copy() || reader.until_innodb_looks_again().await?;
    let after = read(reader, meta, focus, cap, record, kept).await?;
    Ok(RosterPair { before, after, looked_twice })
}
/// The wait that the question is about. If the request already has its lock, the server says what it does instead.
pub(super) fn wait_of(waiter: &mut MysqlActivityPoint) -> &mut ActivityWait<MysqlMetadataLockPoint> {
    waiter.wait.get_or_insert_with(|| ActivityWait {
        class: None,
        native_type: Some(waiter.state.clone()),
        elapsed_ms: None,
        owners: vec![],
        resources: None,
        identified_resources: vec![],
    })
}

/// Who is in front of one session, and what it waits for.
#[derive(Default)]
struct Queued {
    owners: Vec<ActivityWaitOwner>,
    resources: Vec<LockWait<MysqlMetadataLockPoint>>,
    identified: Vec<ObservedWaitResource>,
    /// Whether the server's list shows of one of them that its lock is in the way.
    is_listed: bool,
}

impl Queued {
    fn of<'a>(edges: impl Iterator<Item = &'a Edge>) -> Self {
        let mut queued = Self::default();
        for edge in edges {
            queued.is_listed |= edge.proof == Proof::Listed;
            let owner = edge.owner();
            if !queued.owners.contains(&owner) {
                queued.owners.push(owner);
            }
            let LiveLockWait { session, mode, resource, object, index } = edge.pair.lock_wait();
            let resource = LockWait { session, mode, resource, object, index, native: None };
            if !queued.resources.contains(&resource) {
                queued.resources.push(resource);
            }
            if let Some(resource) = &edge.pair.identified_resource
                && !queued.identified.contains(resource)
            {
                queued.identified.push(resource.clone());
            }
        }
        queued
    }

    fn show_in(self, row: &mut MysqlActivityPoint) {
        if !self.owners.is_empty() {
            row.waiting_on_lock = Some(true);
            if !self.is_listed {
                row.blocking_status = ActivityBlockingStatus::OnlyCandidate;
            }
        }
        let wait = wait_of(row);
        wait.owners = self.owners;
        wait.resources = Some(self.resources);
        wait.identified_resources = self.identified;
    }
}

/// InnoDB's list of the transactions can lack a session of the chain. In the process list it seems to work.
fn waits_for_a_row(row: &mut MysqlActivityPoint) {
    if row.wait.is_none() {
        row.waiting_on_lock = Some(true);
        wait_of(row).native_type = Some(LOCK_WAIT.into());
    }
}

/// InnoDB's list of the transactions can lack the one in front. Its lock says that it's open, since when, and whether it
/// waits too.
fn add_transaction(row: &mut MysqlActivityPoint, edge: &Edge) {
    if edge.owner_waits_for_a_row {
        waits_for_a_row(row);
    }
    if edge.owner_transaction.is_none() {
        return;
    }
    if row.open_transactions.is_none() {
        row.open_transactions = Some(1);
        row.transaction_age_ms = edge.owner_transaction_ms;
    }
    if row.idle && row.key.transaction.is_none() {
        row.key.transaction.clone_from(&edge.owner_transaction);
    }
}

/// Whether this is the session with this number and thread.
fn is(session: &NativeActivityIdentity, (id, thread): (u64, u64)) -> bool {
    session.id == id.to_string() && session.generation == thread.to_string()
}

pub(super) fn correlate(
    root: participants::Frame,
    mut first: participants::Frame,
    end: &participants::Frame,
    rosters: RosterPair,
    participant_limit: bool,
    focus: RequestOrigin<'_>,
    cap: u32,
) -> Result<(participants::Frame, BlockingClosureStatus)> {
    let RosterPair { before, after, looked_twice } = rosters;
    if participants::request_state(&first, focus) != BlockingRequestState::SameStatement
        || participants::request_state(end, focus) != BlockingRequestState::SameStatement
    {
        // A later request on the same thread cannot donate its lock edges to the original victim.
        return Ok((root, BlockingClosureStatus::LockEvidenceLimit));
    }
    let original = root.rows.into_iter().next().ok_or_else(native::invalid)?;
    let mut status = if participant_limit {
        BlockingClosureStatus::ParticipantLimit
    } else if before.limited
        || after.limited
        || first.limited
        || end.limited
        || before.edges.is_empty()
        || before.unclear()
        || after.unclear()
        || before.unnamed
        || after.unnamed
        || !looked_twice
        || !before.same_edges(&after)
    {
        BlockingClosureStatus::LockEvidenceLimit
    } else {
        BlockingClosureStatus::Observed
    };
    let mut observed: Vec<MysqlActivityPoint> = Vec::new();
    for edge in &before.edges {
        // Nobody works in a transaction without a session, so the answer has no row for it.
        let Some(session) = edge.session_in_front() else { continue };
        // Somebody in the queue can also wait for the one that asks.
        if !after.edges.iter().any(|next| edge.same_point(next)) || is(&focus.actor.session, session) {
            continue;
        }
        let matches = |row: &&MysqlActivityPoint| is(&row.key.session, session);
        if let (Some(row), Some(_)) = (first.rows.iter().find(matches), end.rows.iter().find(matches)) {
            if !observed.iter().any(|known| is(&known.key.session, session)) {
                let mut row = row.clone();
                add_transaction(&mut row, edge);
                observed.push(row);
            }
        } else if status == BlockingClosureStatus::Observed {
            status = BlockingClosureStatus::LockEvidenceLimit;
        }
    }
    for row in &mut observed {
        let mut in_front = Queued::of(before.edges.iter().filter(|edge| is(&row.key.session, edge.waiter())));
        // A poll doesn't call somebody blocked who waits in `GET_LOCK()`. In a chain it isn't the head either.
        let waits_for_the_application = crate::activity::waits_for_the_application(&row.state);
        // Its next statement can wait for another lock than the one that named it.
        let by_name = before.by_name.iter().any(|thread| row.key.session.generation == thread.to_string());
        let same_wait = end.rows.iter().any(|last| last.key == row.key && last.state == row.state);
        in_front.is_listed &= !by_name || waits_for_the_application && same_wait;
        let waits = row.waiting_on_lock == Some(true) || waits_for_the_application;
        if !in_front.owners.is_empty() {
            in_front.show_in(row);
        } else if waits && status == BlockingClosureStatus::Observed {
            status = BlockingClosureStatus::DepthLimit;
        }
        // Unlike a poll, this read always has InnoDB's transactions beside the state of the thread. Whoever waits for a
        // row or a table is seen waiting. Only for a lock of the application, a poll doesn't say so.
        if row.wait.is_none() && !waits_for_the_application {
            row.blocking_status = ActivityBlockingStatus::Known;
        }
    }
    // A changed/ended root never substitutes its later statement into the incident. Preserve the checked earlier
    // native request point, while the independent final request guard keeps closure completeness honest.
    let mut waiter =
        first.rows.iter().find(|row| participants::same_request(row, focus)).cloned().unwrap_or(original.clone());
    waiter.statement = original.statement;
    waiter.statement_maintenance = original.statement_maintenance;
    if before.has_row_wait {
        waits_for_a_row(&mut waiter);
    }
    Queued::of(before.edges.iter().filter(|edge| is(&focus.actor.session, edge.waiter()))).show_in(&mut waiter);
    let mut rows = vec![waiter];
    rows.extend(observed);
    let selection = bounded_context_for(&rows, &BTreeSet::from([focus.actor.clone()]), cap)?;
    if selection.closure.status.is_limited() {
        status = selection.closure.status;
    }
    rows.retain(|row| selection.keys.contains(&row.key));
    first.rows = rows;
    Ok((first, status))
}
