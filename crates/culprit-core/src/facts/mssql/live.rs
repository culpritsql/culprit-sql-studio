//! Project settled SQL Server activity after validating the whole original census.
use crate::{LiveState, Result, Session, SessionAction, SessionActionTarget, WaitStat, telemetry::*};
use culprit_mssql::activity::{
    live::LiveReading,
    waits::{BENIGN_WAITS, wait_type_category},
};
use std::collections::BTreeMap;

pub fn bind_live(read: LiveReading) -> Result<LiveState> {
    let frame = read.census;
    let taken_at = frame.snapshot.at.clone();
    let description = CollectionDescription {
        target: frame.context.target.clone(),
        partition: frame.context.partition.clone(),
        source: crate::source_id::SESSIONS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(frame.snapshot),
    };
    if description.activity_read_context()? != frame.context {
        return Err(CollectionStop::InvalidPage.error());
    }
    let (observations, statements): (Vec<_>, Vec<_>) =
        frame.rows.into_iter().map(|row| (super::bind_activity_point(row.point), row.sql)).unzip();
    let activity_census = ActivityCensusRead::new(description, observations, true)?;
    let census = activity_census.frame()?;
    let mut sessions: Vec<_> = activity_census
        .observations
        .iter()
        .zip(statements)
        .map(|(row, sql)| {
            let context =
                read.action_context.as_ref().filter(|_| census.has_session_generation_authority(&row.key.session));
            session_of(row, sql, context)
        })
        .collect();
    sessions.sort_by(|a, b| b.elapsed_ms.partial_cmp(&a.elapsed_ms).unwrap_or(std::cmp::Ordering::Equal));
    let session_actions = if sessions.iter().any(|session| {
        session.action_target.as_ref().is_some_and(|target| target.is_valid_for(SessionAction::Terminate))
    }) {
        vec![SessionAction::Terminate]
    } else {
        Vec::new()
    };
    Ok(LiveState {
        session_census: None,
        activity_census: Some(Box::new(activity_census)),
        notes: read.notes,
        taken_at,
        waits: current_waits(&sessions),
        sessions,
        session_actions,
        session_actions_note: None,
        session_action_route: None,
        blocking: None,
    })
}

fn action_target(facts: &ActivityObservation, context: Option<&NativeReadContext>) -> Option<SessionActionTarget> {
    let context = context?;
    if !facts.has_session_generation_authority() {
        return None;
    }
    let database = context.target.database()?;
    if facts.database.as_deref() != Some(database.database.as_str())
        || facts
            .client
            .as_ref()
            .and_then(|client| client.application.as_deref())
            .is_some_and(|application| application.eq_ignore_ascii_case("culprit"))
    {
        return None;
    }
    let target = SessionActionTarget {
        context: context.clone(),
        activity: facts.key.clone(),
        statement: facts.statement_identity.clone(),
    };
    target.is_valid_for(SessionAction::Terminate).then_some(target)
}

fn number(value: Option<&str>) -> Option<f64> {
    value.and_then(|value| value.parse().ok())
}
fn session_of(facts: &ActivityObservation, sql: Option<String>, context: Option<&NativeReadContext>) -> Session {
    let counters = facts.counters();
    let client = facts.client.as_ref();
    let wait = facts.wait.as_ref();
    let wait_type = wait.and_then(|wait| wait.native_type.clone());
    let blocked_by = wait.and_then(|wait| {
        wait.owners.iter().find_map(|owner| match owner {
            ActivityWaitOwner::Session { id, .. } => Some(id.clone()),
            ActivityWaitOwner::Transaction { native_id, .. } => Some(native_id.clone()),
            ActivityWaitOwner::Unknown { .. } => None,
        })
    });
    Session {
        resource_usage: None,
        progress_eligible: None,
        sql_context: sql.as_ref().map(|_| {
            if facts.key.request.is_some() {
                culprit_protocol::SessionStatementContext::CurrentRequest
            } else {
                culprit_protocol::SessionStatementContext::PriorSessionBatch
            }
        }),
        activity_key: Some(facts.key.clone()),
        id: facts.key.session.id.clone(),
        action_target: action_target(facts, context),
        user: client.and_then(|client| client.user.clone()),
        application: client.and_then(|client| client.application.clone()).filter(|value| !value.is_empty()),
        host: client.and_then(|client| client.host.clone()),
        database: facts.database.clone(),
        state: facts.state.clone(),
        command: facts.command.clone(),
        waiting_on_lock: facts.waiting_on_lock,
        wait: wait_type,
        wait_ms: number(wait.and_then(|wait| wait.elapsed_ms.as_deref())),
        wait_resources: wait.map(|wait| wait.identified_resources.clone()).filter(|resources| !resources.is_empty()),
        blocked_by,
        elapsed_ms: number(facts.elapsed_ms.as_deref().filter(|_| facts.key.request.is_some())),
        transaction_ms: number(facts.transaction_age_ms.as_deref()),
        cpu_ms: number(counters.cpu_ms.as_deref()),
        reads: number(counters.logical_reads.as_deref()),
        sql,
    }
}

fn current_waits(sessions: &[Session]) -> Vec<WaitStat> {
    let mut by: BTreeMap<(&'static str, Option<culprit_model::waits::WaitMechanism>), (f64, f64, String)> =
        BTreeMap::new();
    for s in sessions {
        let Some(wait) = s.wait.as_deref() else {
            continue;
        };
        if BENIGN_WAITS.contains(&wait) {
            continue;
        }
        let Some(wait_ms) = s.wait_ms else { continue };
        let entry = by.entry((wait_type_category(wait), culprit_mssql::activity::waits::mechanism(wait))).or_default();
        entry.0 += wait_ms;
        entry.1 += 1.0;
        if entry.2.is_empty() {
            entry.2 = wait.to_string();
        }
    }
    let mut out: Vec<WaitStat> = by
        .into_iter()
        .map(|((category, mechanism), (ms, tasks, wait_type))| WaitStat {
            mechanism,
            category: category.into(),
            wait_type: Some(wait_type),
            wait_ms: Some(ms),
            tasks: Some(tasks),
        })
        .collect();
    out.sort_by(|a, b| b.compare_duration(a));
    out
}
