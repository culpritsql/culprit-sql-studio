//! Pair exact native edges with both selected native session points. What an owner runs or ran last is context: any
//! statement of its transaction can have taken the lock.
use super::*;
use crate::lock_capture::LiveLockWait;
use crate::metadata_locks::MysqlMetadataLockPoint;
use crate::reads::native::locks::selected::{self, Edge, InFront, Proof};
use culprit_model::{NativeActivityIdentity, wait_resources::ObservedWaitResource};
use culprit_protocol::activity::{ActivityBlockingStatus, ActivityWaitOwner};
use culprit_protocol::activity::{ActivityWait, LockWait, bounded_context_for};
use std::collections::BTreeSet;

pub(super) struct Roster {
    edges: Vec<Edge>,
    limited: bool,
    /// Who may be in the way as well. The server's list doesn't say.
    unclear: Vec<Edge>,
}
/// Paired selected native edge rosters retain their original acquisition order.
pub(super) struct RosterPair {
    pub before: Roster,
    pub after: Roster,
}
pub(super) struct Participants {
    pub ids: Vec<u64>,
    pub limited: bool,
}
impl Roster {
    pub fn participants(&self, focus: RequestOrigin<'_>, cap: u32) -> Result<Participants> {
        let root = session_id(&focus.actor.session.id)?;
        let mut ids = BTreeSet::from([root]);
        let owners = self.edges.iter().map(|edge| edge.pair.blocking).collect::<BTreeSet<_>>();
        let limited = owners.len().saturating_add(1) > cap as usize;
        ids.extend(owners.into_iter().take(cap.saturating_sub(1) as usize));
        Ok(Participants { ids: ids.into_iter().collect(), limited })
    }
    fn add(&mut self, answer: selected::Edges, asked: &[u64]) -> Result<()> {
        self.limited |= answer.limited;
        let sessions = |edge: &Edge| (edge.pair.session, edge.pair.blocking, edge.proof == Proof::Listed);
        let sessions: Vec<_> = answer.edges.iter().map(sessions).collect();
        for (mut edge, proof) in answer.edges.into_iter().zip(selected::proofs(&sessions)) {
            if !asked.contains(&edge.waiter_thread) || edge.pair.session == edge.pair.blocking {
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
    /// Whether somebody may be in the way whom these edges don't name.
    pub fn unclear(&self) -> bool {
        self.unclear.iter().any(|edge| !self.edges.iter().any(|named| named.owner() == edge.owner()))
    }
    /// Whether the server listed nobody, and nothing is missing in its answer.
    pub fn lists_nobody(&self) -> bool {
        self.edges.is_empty() && self.unclear.is_empty() && !self.limited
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
    metadata_locks: bool,
) -> Result<Roster> {
    let root = session_id(&focus.actor.session.id)?;
    let thread = native_thread(focus)?;
    let limit = super::edge_limit(cap);
    let mut roster = Roster { edges: Vec::new(), limited: false, unclear: Vec::new() };
    roster.add(selected::rows(reader, meta, (root, thread), limit).await?, &[thread])?;
    if !metadata_locks {
        return Ok(roster);
    }
    roster.add(selected::tables(reader, meta, &[thread], limit).await?, &[thread])?;
    // Whoever waits in front of this request says who is at the head of the queue.
    let in_front = roster.edges.iter().filter(|edge| edge.in_front == InFront::ComesFirst);
    let in_front: BTreeSet<_> = in_front.map(|edge| edge.owner_thread).collect();
    if !in_front.is_empty() {
        let threads: Vec<_> = in_front.into_iter().collect();
        roster.add(selected::tables(reader, meta, &threads, limit).await?, &threads)?;
    }
    Ok(roster)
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
            let (id, thread) = edge.owner();
            let owner = ActivityWaitOwner::Session { id: id.to_string(), generation: Some(thread.to_string()) };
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
    let RosterPair { before, after } = rosters;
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
        || !before.same_edges(&after)
    {
        BlockingClosureStatus::LockEvidenceLimit
    } else {
        BlockingClosureStatus::Observed
    };
    let mut observed: Vec<MysqlActivityPoint> = Vec::new();
    for edge in &before.edges {
        // Somebody in the queue can also wait for the one that asks.
        if !after.edges.iter().any(|next| edge.same_point(next)) || is(&focus.actor.session, edge.owner()) {
            continue;
        }
        let matches = |row: &&MysqlActivityPoint| is(&row.key.session, edge.owner());
        if let (Some(row), Some(_)) = (first.rows.iter().find(matches), end.rows.iter().find(matches)) {
            if !observed.iter().any(|known| known.key == row.key) {
                observed.push(row.clone());
            }
        } else if status == BlockingClosureStatus::Observed {
            status = BlockingClosureStatus::LockEvidenceLimit;
        }
    }
    for row in &mut observed {
        let in_front = Queued::of(before.edges.iter().filter(|edge| is(&row.key.session, edge.waiter())));
        if !in_front.owners.is_empty() {
            in_front.show_in(row);
        } else if row.waiting_on_lock == Some(true) && status == BlockingClosureStatus::Observed {
            status = BlockingClosureStatus::DepthLimit;
        }
        // Unlike a poll, this read always has InnoDB's transactions beside the state of the thread. Whoever waits for a
        // row or a table is seen waiting. Only a lock of the application can have an owner that nobody names.
        if row.wait.is_none() && !row.state.eq_ignore_ascii_case(crate::activity::APPLICATION_LOCK_STATE) {
            row.blocking_status = ActivityBlockingStatus::Known;
        }
    }
    // A changed/ended root never substitutes its later statement into the incident. Preserve the checked earlier
    // native request point, while the independent final request guard keeps closure completeness honest.
    let mut waiter =
        first.rows.iter().find(|row| participants::same_request(row, focus)).cloned().unwrap_or(original.clone());
    waiter.statement = original.statement;
    waiter.statement_maintenance = original.statement_maintenance;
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
