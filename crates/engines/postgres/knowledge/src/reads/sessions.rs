//! Live PostgreSQL sessions and guarded actions over one borrowed reader.
//! Native PID signalling still has a check-to-signal race.
use super::native::{self, local_context::Context};
use crate::{
    backend_activity::LiveSessions,
    family::{activity::left_out, session::actions},
};
use culprit_model::{Engine, Environment, Error, Result, SessionAction, session_number, t};
use culprit_protocol::{
    CollectionBudget, Session, SessionActionOutcome, SessionActionTarget,
    text_query::{ArrayParameter, QueryRead},
};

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
    let action_context = if environment.is_production() { None } else { Context::observe(reader, &meta).await? };
    let mut frame = native::activity::observe(reader, &meta, budget).await?;
    let notes = left_out(frame.records.len(), frame.native_rows).into_iter().collect();
    let blocking_is_complete = frame.has_every_wait();
    native::activity::blockers(
        reader,
        &mut frame,
        native::activity::BlockingReadOptions {
            minimum_request_age_ms: 0,
            version: meta.version,
            database_oid: &meta.database_oid,
            max_snapshot_rows: budget.max_snapshot_rows as usize,
            lock_projection: native::activity::LockProjection::Labels,
        },
    )
    .await?;
    let keys = frame.observations().into_iter().map(|row| row.key).collect();
    let cap = (budget.page_bytes as usize / frame.records.len().max(1))
        .saturating_sub(SESSION_OVERHEAD_BYTES)
        .min(budget.max_sql_bytes as usize);
    native::activity::enrich(reader, &mut frame, &keys, cap, owner.grammar()).await?;
    let action_context = match action_context {
        Some(context) => context.recheck(reader, host, port).await?,
        None => None,
    };

    let sessions: Vec<Session> = frame
        .records
        .iter()
        .map(|record| {
            let mut session = native::activity::project(record);
            session.action_target =
                action_context.as_ref().and_then(|context| actions::target(context, record.facts.as_ref()?));
            session
        })
        .filter(|row| row.application.as_deref() != Some("culprit"))
        .collect();
    let unresolved_owners = native::activity::unresolved_owners(&frame);
    let session_actions = actions::offered(&sessions, environment, owner.spec());
    Ok(LiveSessions {
        taken_at: frame.at,
        notes,
        blocking_is_complete,
        sessions,
        unresolved_owners,
        locks: frame.locks,
        session_actions,
    })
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
        &native::activity::target_query(metadata.version >= 140_000, pid, "'client backend'", ""),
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
