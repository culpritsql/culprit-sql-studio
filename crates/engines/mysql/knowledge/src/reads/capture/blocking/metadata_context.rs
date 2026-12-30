//! Optional deeper orchestration reuses the held reader, one-hop decoder and paired native participant owner.
use super::*;
use crate::metadata_locks::{
    LockActor, LockEndpoint, MysqlMetadataLockAvailability, MysqlMetadataLockPoint, TicketSnapshot, qualify_point,
};
use crate::reads::native::locks::metadata_context as tickets;
use culprit_protocol::activity::{LockWait, MAX_ACTIVITY_LOCK_RESOURCES};
use std::collections::BTreeSet;

pub(super) async fn observe<R: QueryRead>(
    reader: &mut R,
    meta: &Metadata,
    focus: RequestOrigin<'_>,
    budget: &CollectionBudget,
    grammar: &culprit_model::GrammarProfile,
) -> Result<Observation> {
    let root_sql = (budget.max_sql_bytes as usize).min(budget.total_bytes as usize / 8);
    let root = participants::root(reader, meta, focus, root_sql, grammar).await?;
    let state = participants::request_state(&root, focus);
    if state != BlockingRequestState::SameStatement {
        return Ok(Observation {
            frame: participants::Frame { rows: vec![], ..root },
            binding: if state == BlockingRequestState::Missing {
                FocusedRequestBinding::ParticipantMissing
            } else {
                FocusedRequestBinding::ParticipantChanged
            },
            membership: FocusedRequestMembership::NotObserved,
            request_end: BlockingRequestState::NotRead,
            status: BlockingClosureStatus::NotRead,
            unnamed: None,
            gap: None,
            gap_of_locks: None,
            left_out: 0,
        });
    }
    // One guard row and one native lookahead are inside the unchanged caller/native response-row ceiling.
    let limit = crate::reads::capture::blocking::ticket_limit(budget);
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let record = edges::Record::of(true, &root, grammar);
    // Each look at the tickets is a read of its own beside those of a plain question.
    let (first_kept, last_kept) = (KEPT_AT_THE_FIRST_LOOK + 2 * ONE_READ, KEPT_AT_THE_SECOND_LOOK + ONE_READ);
    let before = edges::read(reader, meta, focus, budget.max_snapshot_rows, record, first_kept).await?;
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
    let first = participants::selected(reader, meta, &ids, &first_tickets.at).await?;
    let rosters = edges::read_again(reader, meta, focus, budget.max_snapshot_rows, record, before, last_kept).await?;
    let last_tickets = tickets::read(reader, &meta.connection.database_name, native_thread(focus)?, limit).await?;
    let end = participants::selected(reader, meta, &ids, &last_tickets.at).await?;
    ordered(&root.at, &first_tickets.at)?;
    ordered(&first_tickets.at, &first.at)?;
    ordered(&first.at, &last_tickets.at)?;
    ordered(&last_tickets.at, &end.at)?;
    let point = point(meta, focus, &first, &end, &first_tickets, &last_tickets, selected.limited)?;
    let request_end = participants::request_state(&end, focus);
    let has_unread = first_tickets.has_unread() || last_tickets.has_unread();
    let unnamed = unnamed([&rosters.before, &rosters.after], [&root, &end], focus)
        .or(has_unread.then_some(MissingReason::UnclearLock));
    let (mut frame, status) =
        edges::correlate(root, first.clone(), &end, rosters, selected.limited, focus, budget.max_snapshot_rows)?;
    // Whoever stays in the answer is asked for a text, also if the one that waited has gone on.
    frame.statements.clone_from(&first.statements);
    for actor in &first.rows {
        if actor.key.session == focus.actor.session && actor.key != *focus.actor {
            continue;
        }
        if point.accepts_actor(&actor.key) && !frame.rows.iter().any(|known| known.key == actor.key) {
            frame.rows.push(actor.clone());
        }
    }
    let original = frame.rows.iter_mut().find(|row| row.key == *focus.actor).ok_or_else(native::invalid)?;
    let resources = edges::wait_of(original).resources.get_or_insert_with(Vec::new);
    if resources.len() >= MAX_ACTIVITY_LOCK_RESOURCES {
        return Err(CollectionStop::RowLimit.error());
    }
    resources.push(LockWait {
        session: focus.actor.session.id.clone(),
        mode: None,
        resource: Some("METADATA".into()),
        object: None,
        index: None,
        native: Some(Box::new(point)),
    });
    let gap = participants::missing_transactions([&first, &end], &frame);
    Ok(Observation {
        frame,
        binding: FocusedRequestBinding::Matched,
        membership: FocusedRequestMembership::Observed,
        request_end,
        status,
        unnamed,
        gap,
        gap_of_locks: None,
        left_out: 0,
    })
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
