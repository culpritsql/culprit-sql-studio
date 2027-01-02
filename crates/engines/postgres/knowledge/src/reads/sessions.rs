//! Live PostgreSQL sessions and guarded actions over one borrowed reader.
//! Native PID signalling still has a check-to-signal race.
use super::native::{self, local_context::Context};
use crate::{
    backend_activity::LiveSessions,
    family::{
        activity::left_out,
        session::{actions, parts::Parts, unseen_sessions},
    },
    prepared_transactions::put_names_into_ids,
};
use culprit_model::{
    Engine, Environment, Error, Result, SessionAction,
    derived_diagnosis::PreparedTransaction,
    i18n::{MessageValue, ReportText},
    message, session_number, t,
};
use culprit_protocol::{
    CollectionBudget, MAX_BLOCKING_LOOKUPS, Session, SessionActionOutcome, SessionActionTarget,
    activity::AnswerPart,
    text_query::{ArrayParameter, QueryRead},
};

mod unseen;
use unseen::Unseen;

pub const ACTION_QUERIES: u32 = 7; // Owned setup, two metadata/member bounds, one backend point and one signal.
const SESSION_OVERHEAD_BYTES: usize = 1024;

pub async fn live(
    reader: &mut impl QueryRead,
    host: &str,
    port: u16,
    owner: Engine,
    environment: Environment,
    budget: &CollectionBudget,
) -> Result<LiveSessions> {
    let meta = native::metadata::read(reader, host, port).await?;
    let unseen_sessions = match meta.full_visibility {
        true => None,
        false => Some(unseen_sessions(reader, owner.spec(), "pg_read_all_stats").await?),
    };
    let action_context = if environment.is_production() { None } else { Context::observe(reader, &meta).await? };
    let mut frame = native::activity::observe(reader, &meta, budget).await?;
    let mut notes: Vec<_> = left_out(frame.records.len(), frame.native_rows).into_iter().collect();
    let has_every_wait = frame.has_every_wait();
    // The sessions are there. Everything after them only adds a part.
    let mut parts = Parts::default();
    let walk = native::activity::observe_blocking(
        reader,
        &mut frame,
        native::activity::BlockingReadOptions {
            minimum_request_age_ms: 0,
            version: meta.version,
            database_oid: &meta.database_oid,
            // The blockers get places of their own. They can be in another database, or among those left out.
            max_snapshot_rows: (budget.max_snapshot_rows + MAX_BLOCKING_LOOKUPS) as usize,
        },
    );
    let walk = parts.ask(AnswerPart::Locks, walk).await?;
    // Only the connection that read the sessions can say that they are still of the same server.
    let session_actions_note = (action_context.is_some() && parts.has_lost_its_session())
        .then(|| t!("provider.postgres.sessions.actions_need_connection"));
    let action_context = match action_context {
        Some(context) if !parts.has_lost_its_session() => context.recheck(reader, host, port).await?,
        _ => None,
    };
    if let Some(walk) = &walk {
        let names = native::activity::name_locks(reader, &mut frame, meta.version, &walk.asked);
        parts.ask(AnswerPart::ObjectName, names).await?;
        native::activity::name_prepared(reader, &mut frame, &mut parts).await?;
        let rows = frame.records.iter_mut().filter_map(|record| record.facts.as_mut());
        notes.extend(rows.filter_map(put_names_into_ids).max().and_then(|why| without_a_name(&why)));
        notes.extend(walk.status.is_limited().then(|| limited_walk(walk)));
    }
    let mut unresolved_owners = native::activity::unresolved_owners(&frame);
    let mut unseen = Unseen::default();
    if walk.is_some() && unseen_sessions.is_some() {
        let read = unseen::read(reader, meta.version, &frame, &mut unresolved_owners);
        unseen = parts.ask(AnswerPart::Locks, read).await?.unwrap_or_default();
        let most = MAX_BLOCKING_LOOKUPS as usize;
        notes.extend((unseen.waiting > most).then(|| not_followed(most, unseen.waiting)));
    }
    let keys = frame.observations().into_iter().map(|row| row.key).collect();
    let cap = (budget.page_bytes as usize / frame.records.len().max(1))
        .saturating_sub(SESSION_OVERHEAD_BYTES)
        .min(budget.max_sql_bytes as usize);
    let texts = native::activity::enrich(reader, &mut frame, &keys, cap, owner.grammar());
    parts.ask(AnswerPart::Statements, texts).await?;

    let sessions: Vec<Session> = frame
        .records
        .iter()
        .map(|record| {
            let mut session = native::activity::project(record);
            session.action_target =
                action_context.as_ref().and_then(|context| actions::target(context, record.facts.as_ref()?));
            session
        })
        .chain(unseen.sessions)
        .filter(|row| row.application.as_deref() != Some("culprit"))
        .collect();
    frame.locks.extend(unseen.locks);
    let session_actions = actions::offered(&sessions, environment, owner.spec());
    Ok(LiveSessions {
        taken_at: frame.at,
        notes,
        missing: parts.into_missing(),
        blocking_is_complete: unseen_sessions.is_none()
            && has_every_wait
            && walk.is_some_and(|walk| !walk.status.is_limited()),
        sessions,
        unresolved_owners,
        locks: frame.locks,
        session_actions,
        session_actions_note,
        unseen_sessions,
    })
}

/// `None` if the question failed. Then the view already says that a part of the answer is missing.
fn without_a_name(why: &PreparedTransaction) -> Option<ReportText> {
    let why = match why {
        PreparedTransaction::Ended => "ended",
        PreparedTransaction::OneOfSeveral => "several",
        PreparedTransaction::Named { .. } | PreparedTransaction::NotAsked | PreparedTransaction::NotTold => {
            return None;
        }
    };
    Some(message!("provider.postgres.sessions.prepared_unnamed", why = MessageValue::keyword(why)).into())
}

/// What a view can't say about the waiting sessions, because they wait for too many others.
fn limited_walk(walk: &native::activity::BlockingWalk) -> ReportText {
    let count = |sessions: usize| MessageValue::Digits(sessions.to_string());
    if walk.not_asked > 0 {
        not_followed(walk.asked.len(), walk.asked.len() + walk.not_asked)
    } else {
        message!("provider.postgres.sessions.blockers_missing", limit = count(MAX_BLOCKING_LOOKUPS as usize)).into()
    }
}

fn not_followed(asked: usize, waiting: usize) -> ReportText {
    let count = |sessions: usize| MessageValue::Digits(sessions.to_string());
    message!("provider.postgres.sessions.waits_not_followed", asked = count(asked), waiting = count(waiting)).into()
}

pub async fn interrupt_from<R: QueryRead>(
    reader: &mut R,
    host: &str,
    port: u16,
    target: &SessionActionTarget,
    action: SessionAction,
    budget: &CollectionBudget,
) -> Result<SessionActionOutcome> {
    actions::validate(target, action, crate::ID)?;
    let pid = u32::try_from(session_number(&target.activity.session.id)?)
        .ok()
        .filter(|pid| *pid > 0 && *pid <= i32::MAX as u32)
        .ok_or_else(|| {
            Error::invalid(t!("provider.postgres.error.not_a_pid", session = &target.activity.session.id))
        })?;
    let opening = reader.connection_generation();
    let metadata = native::metadata::activity(reader, host, port).await?;
    let generation = opening.or_else(|| reader.connection_generation());
    let before = Context::observe(reader, &metadata).await?.ok_or_else(SessionActionTarget::unavailable)?;
    let frame = native::activity::observe_rows(
        reader,
        &native::activity::target_query(
            crate::backend_activity::view_columns(metadata.version),
            pid,
            "'client backend'",
            "",
        ),
        &metadata.database_oid_string(),
        budget,
    )
    .await?;
    let [record] = frame.records.as_slice() else {
        return Err(SessionActionTarget::changed());
    };
    let original = record.facts.as_ref().ok_or_else(SessionActionTarget::changed)?;
    if original.client.as_ref().and_then(|client| client.application.as_deref()) == Some("culprit") {
        return Err(Error::invalid(t!("provider.postgres.session.own", pid = pid.to_string())));
    }
    let context = before.recheck(reader, host, port).await?.ok_or_else(SessionActionTarget::changed)?;
    let current = actions::target(&context, original).ok_or_else(SessionActionTarget::changed)?;
    actions::confirm(target, &current, action, generation, reader.connection_generation())?;
    signal(reader, pid, target, action).await
}

async fn signal<R: QueryRead>(
    reader: &mut R,
    pid: u32,
    target: &SessionActionTarget,
    action: SessionAction,
) -> Result<SessionActionOutcome> {
    let sql = crate::interactive::signal_backend_sql(action);
    let params = crate::interactive::signal_backend_parameters(pid, target, action)?;
    let rows = reader.query_array_rows(sql, ArrayParameter::Text(params), 1).await?;
    if rows.len() != 1 {
        return Err(SessionActionTarget::changed());
    }
    if !matches!(rows[0].text("signalled").as_deref(), Some("t" | "true")) {
        return Err(SessionActionTarget::signal_failed());
    }
    Ok(SessionActionOutcome::SignalSent)
}

#[cfg(test)]
mod tests;
