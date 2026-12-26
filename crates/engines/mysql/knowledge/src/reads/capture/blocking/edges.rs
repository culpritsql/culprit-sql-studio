//! Pair exact native edges with both selected native session points. What an owner runs or ran last is context: any
//! statement of its transaction can have taken the lock.
use super::*;
use crate::metadata_locks::MysqlMetadataLockPoint;
use crate::reads::native::locks::selected::{self, Edge, Family};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_protocol::activity::{ActivityBlockingStatus, ActivityWaitOwner};
use culprit_protocol::activity::{ActivityWait, LockWait, bounded_context_for};
use std::collections::BTreeSet;

pub(super) struct Roster {
    edges: Vec<Edge>,
    limited: bool,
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
    let mut roster = Roster { edges: Vec::new(), limited: false };
    for family in std::iter::once(Family::Data).chain(metadata_locks.then_some(Family::Metadata)) {
        let point = selected::read(reader, meta, family, root, thread, limit).await?;
        roster.limited |= point.limited;
        for edge in point.edges {
            if edge.pair.session != root || edge.waiter_thread != thread || edge.pair.blocking == root {
                return Err(native::invalid());
            }
            if !roster.edges.iter().any(|known| known.same_point(&edge)) {
                roster.edges.push(edge);
            }
        }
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
        || !before.same_edges(&after)
    {
        BlockingClosureStatus::LockEvidenceLimit
    } else {
        BlockingClosureStatus::Observed
    };
    let mut observed = Vec::new();
    let mut owners = Vec::new();
    let mut resources = Vec::new();
    let mut identified = Vec::new();
    for edge in &before.edges {
        let owner = ActivityWaitOwner::Session {
            id: edge.pair.blocking.to_string(),
            generation: Some(edge.owner_thread.to_string()),
        };
        if !owners.contains(&owner) {
            owners.push(owner);
        }
        let crate::lock_capture::LiveLockWait { session, mode, resource, object, index } = edge.pair.lock_wait();
        let resource = LockWait { session, mode, resource, object, index, native: None };
        if !resources.contains(&resource) {
            resources.push(resource);
        }
        if let Some(resource) = &edge.pair.identified_resource
            && !identified.contains(resource)
        {
            identified.push(resource.clone());
        }
        if !after.edges.iter().any(|next| edge.same_point(next)) {
            continue;
        }
        let matches = |row: &&MysqlActivityPoint| {
            row.key.session.id == edge.pair.blocking.to_string()
                && row.key.session.generation == edge.owner_thread.to_string()
        };
        if let (Some(row), Some(last)) = (first.rows.iter().find(matches), end.rows.iter().find(matches)) {
            let mut row = row.clone();
            // What it ran at first is over. The key names the request, so nothing else can differ.
            if row.key != last.key {
                row.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
                row.statement_maintenance = None;
            }
            if row.waiting_on_lock == Some(true) && status == BlockingClosureStatus::Observed {
                status = BlockingClosureStatus::DepthLimit;
            }
            // Unlike a poll, this read always has InnoDB's transactions beside the state of the thread. Whoever waits for a
            // row or a table is seen waiting. Only a lock of the application can have an owner that nobody names.
            if row.wait.is_none() && !row.state.eq_ignore_ascii_case(crate::activity::APPLICATION_LOCK_STATE) {
                row.blocking_status = ActivityBlockingStatus::Known;
            }
            if !observed.iter().any(|known: &MysqlActivityPoint| known.key == row.key) {
                observed.push(row);
            }
        } else if status == BlockingClosureStatus::Observed {
            status = BlockingClosureStatus::LockEvidenceLimit;
        }
    }
    // A changed/ended root never substitutes its later statement into the incident. Preserve the checked earlier
    // native request point, while the independent final request guard keeps closure completeness honest.
    let mut waiter =
        first.rows.iter().find(|row| participants::same_request(row, focus)).cloned().unwrap_or(original.clone());
    waiter.statement = original.statement;
    waiter.statement_maintenance = original.statement_maintenance;
    if !owners.is_empty() {
        waiter.waiting_on_lock = Some(true);
    }
    let wait = wait_of(&mut waiter);
    wait.owners = owners;
    wait.resources = Some(resources);
    wait.identified_resources = identified;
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
