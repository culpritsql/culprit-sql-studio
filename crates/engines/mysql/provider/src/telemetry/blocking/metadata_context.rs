//! Optional deeper orchestration reuses the held reader, one-hop decoder and paired native participant owner.
use super::*;
use crate::native::locks::metadata_context as tickets;
use culprit_mysql_knowledge::metadata_locks::{
    LockActor, LockEndpoint, MysqlMetadataLockAvailability, MysqlMetadataLockPoint, TicketSnapshot, qualify_point,
};
use culprit_protocol::activity::{LockWait, MAX_ACTIVITY_LOCK_RESOURCES};

pub(super) async fn observe<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    focus: &ActivityRequestFocus,
    budget: &CollectionBudget,
    grammar: &culprit_core::dialect::GrammarProfile,
) -> Result<Observation> {
    let root_sql = (budget.max_sql_bytes as usize).min(budget.total_bytes as usize / 8);
    let root = participants::root(reader, meta, focus, true, root_sql, grammar).await?;
    let state = participants::request_state(&root, focus);
    if state != BlockingRequestState::SameStatement {
        return Ok(Observation {
            frame: participants::Frame { rows: vec![], at: root.at, limited: root.limited },
            binding: if state == BlockingRequestState::Missing {
                FocusedRequestBinding::ParticipantMissing
            } else {
                FocusedRequestBinding::ParticipantChanged
            },
            membership: FocusedRequestMembership::NotObserved,
            request_end: BlockingRequestState::NotRead,
            status: BlockingClosureStatus::NotRead,
        });
    }
    // One guard row and one native lookahead are inside the unchanged caller/native response-row ceiling.
    let limit = budget.max_snapshot_rows.saturating_sub(2).min(MAX_BLOCKING_PARTICIPANTS - 2);
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let before = edges::read(reader, meta, focus, budget.max_snapshot_rows).await?;
    let first_tickets = tickets::read(reader, &meta.connection.database_name, native_thread(focus)?, limit).await?;
    let mut selected = before.participants(focus, budget.max_snapshot_rows)?;
    let mut ids = selected.ids.into_iter().collect::<BTreeSet<_>>();
    for id in first_tickets.participant_ids() {
        if ids.contains(&id) {
            continue;
        }
        if ids.len() == budget.max_snapshot_rows as usize {
            selected.limited = true;
            continue;
        }
        ids.insert(id);
    }
    let ids = ids.into_iter().collect::<Vec<_>>();
    // Bound combined current SQL, not only each field. Sleeping/completed previous SQL stays uncollected.
    let context_sql = (budget.max_sql_bytes as usize).min(budget.total_bytes as usize / (8 * ids.len().max(1)));
    let first = participants::selected_with_statements(reader, meta, &ids, context_sql, grammar).await?;
    let after = edges::read(reader, meta, focus, budget.max_snapshot_rows).await?;
    let last_tickets = tickets::read(reader, &meta.connection.database_name, native_thread(focus)?, limit).await?;
    let end = participants::selected_with_statements(reader, meta, &ids, context_sql, grammar).await?;
    ordered(&root.at, &first_tickets.at)?;
    ordered(&first_tickets.at, &first.at)?;
    ordered(&first.at, &last_tickets.at)?;
    ordered(&last_tickets.at, &end.at)?;
    let point = point(meta, focus, &first, &end, &first_tickets, &last_tickets, selected.limited)?;
    let request_end = participants::request_state(&end, focus);
    let (mut frame, status) = edges::correlate(
        root,
        first.clone(),
        &end,
        edges::RosterPair { before, after },
        selected.limited,
        focus,
        budget.max_snapshot_rows,
    )?;
    for row in &mut frame.rows {
        if row.point.key != focus.original.key
            && let Some(current) = first.rows.iter().find(|current| current.point.key == row.point.key)
            && end.rows.iter().any(|last| same_actor(current, last))
        {
            row.point.statement = current.point.statement.clone();
        }
    }
    for actor in &first.rows {
        if actor.point.key.session == focus.original.key.session && actor.point.key != focus.original.key {
            continue;
        }
        if point.accepts_actor(&actor.point.key) && !frame.rows.iter().any(|known| known.point.key == actor.point.key) {
            frame.rows.push(actor.clone());
        }
    }
    let original = frame.rows.iter_mut().find(|row| row.point.key == focus.original.key).ok_or_else(native::invalid)?;
    if original.lock.is_none() && original.point.wait.is_none() {
        return Err(native::invalid());
    }
    let resources = &mut original.lock.get_or_insert_with(BlockingLocks::default).resources;
    if resources.len() >= MAX_ACTIVITY_LOCK_RESOURCES {
        return Err(CollectionStop::RowLimit.error());
    }
    resources.push(LockWait {
        session: original.point.key.session.id.clone(),
        mode: None,
        resource: Some("METADATA".into()),
        object: None,
        index: None,
        native: Some(Box::new(point)),
    });
    Ok(Observation {
        frame,
        binding: FocusedRequestBinding::Matched,
        membership: FocusedRequestMembership::Observed,
        request_end,
        status,
    })
}
fn same_actor(first: &BlockingParticipant, last: &BlockingParticipant) -> bool {
    first.point.key == last.point.key
        && first.point.statement_identity == last.point.statement_identity
        && first.point.idle == last.point.idle
}
fn lock_actor(row: &BlockingParticipant) -> LockActor<'_> {
    LockActor { key: &row.point.key, statement: row.point.statement_identity.as_ref(), idle: row.point.idle }
}

fn point(
    meta: &Metadata,
    focus: &ActivityRequestFocus,
    first: &participants::Frame,
    last: &participants::Frame,
    before: &TicketSnapshot,
    after: &TicketSnapshot,
    limited: bool,
) -> Result<MysqlMetadataLockPoint> {
    qualify_point(
        meta.connection.flavor,
        &focus.original.key,
        LockEndpoint {
            tickets: before,
            actors: first.rows.iter().map(lock_actor).collect(),
            subject_matches: participants::request_state(first, focus) == BlockingRequestState::SameStatement,
            limited: first.limited,
        },
        LockEndpoint {
            tickets: after,
            actors: last.rows.iter().map(lock_actor).collect(),
            subject_matches: participants::request_state(last, focus) == BlockingRequestState::SameStatement,
            limited: last.limited,
        },
        limited,
    )
}
pub(super) fn limited(frame: &participants::Frame) -> bool {
    frame.limited
        || frame
            .rows
            .iter()
            .filter_map(|row| row.lock.as_ref())
            .flat_map(|lock| &lock.resources)
            .filter_map(|lock| lock.native.as_deref())
            .any(|point| point.availability == MysqlMetadataLockAvailability::Limited)
}
#[cfg(test)]
mod tests;
