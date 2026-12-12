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
    focus: RequestOrigin<'_>,
    budget: &CollectionBudget,
    grammar: &culprit_model::GrammarProfile,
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
        if row.key != *focus.actor
            && let Some(current) = first.rows.iter().find(|current| current.key == row.key)
            && end.rows.iter().any(|last| same_actor(current, last))
        {
            row.statement = current.statement.clone();
            row.statement_maintenance = current.statement_maintenance;
        }
    }
    for actor in &first.rows {
        if actor.key.session == focus.actor.session && actor.key != *focus.actor {
            continue;
        }
        if point.accepts_actor(&actor.key) && !frame.rows.iter().any(|known| known.key == actor.key) {
            frame.rows.push(actor.clone());
        }
    }
    let original = frame.rows.iter_mut().find(|row| row.key == *focus.actor).ok_or_else(native::invalid)?;
    let wait = original.wait.as_mut().ok_or_else(native::invalid)?;
    let resources = wait.resources.get_or_insert_with(Vec::new);
    if resources.len() >= MAX_ACTIVITY_LOCK_RESOURCES {
        return Err(CollectionStop::RowLimit.error());
    }
    resources.push(LockWait {
        session: original.key.session.id.clone(),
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
fn same_actor(first: &MysqlActivityPoint, last: &MysqlActivityPoint) -> bool {
    first.key == last.key && first.statement_identity == last.statement_identity && first.idle == last.idle
}
fn lock_actor(row: &MysqlActivityPoint) -> LockActor<'_> {
    LockActor { key: &row.key, statement: row.statement_identity.as_ref(), idle: row.idle }
}

fn point(
    meta: &Metadata,
    focus: RequestOrigin<'_>,
    first: &participants::Frame,
    last: &participants::Frame,
    before: &TicketSnapshot,
    after: &TicketSnapshot,
    limited: bool,
) -> Result<MysqlMetadataLockPoint> {
    qualify_point(
        meta.connection.flavor,
        focus.actor,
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
            .flat_map(|row| row.wait.iter())
            .flat_map(|wait| wait.resources.iter().flatten())
            .filter_map(|lock| lock.native.as_deref())
            .any(|point| point.availability == MysqlMetadataLockAvailability::Limited)
}
#[cfg(any(test, feature = "native-test-support"))]
pub(super) mod tests;
