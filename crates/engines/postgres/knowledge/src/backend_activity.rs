//! Native activity and relation-lock participants from the same PostgreSQL read.
use crate::{
    relation_locks::PostgresLockPoint,
    transaction_metadata::{ActorWitness, TransactionActor},
};
use culprit_model::{ActivityKey, ActivityScopeBasis, GrammarProfile, Result};
use culprit_protocol::{
    CollectionStop, NativeRow, Session,
    activity::{ActivityDetailStatus, ActivityFrameParticipant, ActivityPoint, ActivityWaitOwner, LockWait},
};
use family_knowledge::{
    activity::{self, ActivityRow},
    activity_point::BackendSample,
};
use std::{collections::BTreeSet, future::Future};

pub type BackendPoint = ActivityPoint<BackendSample, PostgresLockPoint>;
impl TransactionActor for BackendPoint {
    fn transaction_witness(&self) -> Option<ActorWitness<'_>> {
        (self.is_valid()
            && self.has_session_generation_authority()
            && matches!(self.scope, ActivityScopeBasis::SessionDatabase | ActivityScopeBasis::RequestDatabase))
        .then_some(ActorWitness {
            key: &self.key,
            database_oid: self.session.database_oid.as_deref(),
            backend_type: self.session.backend_type.as_deref(),
            idle: self.idle,
            statement_available: self.statement.is_available(),
        })
    }
    fn transaction_database_matches(&self, database: &str) -> bool {
        self.scope != ActivityScopeBasis::RequestDatabase
            || self.database.as_deref().is_none_or(|name| name == database)
    }
}
fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

pub struct ActivityRecord<R> {
    pub facts: Option<BackendPoint>,
    pub row: R,
    pub sql: Option<String>,
}

impl<R: NativeRow> ActivityRecord<R> {
    pub fn native_text(&self, name: &str) -> Option<String> {
        self.row.value(name).flatten().map(str::to_owned)
    }
}

pub struct ActivityFrame<R> {
    pub at: String,
    pub records: Vec<ActivityRecord<R>>,
    pub locks: Vec<LockWait<PostgresLockPoint>>,
}

impl<R: NativeRow> ActivityFrame<R> {
    pub fn observations(&self) -> Vec<BackendPoint> {
        self.records.iter().filter_map(|row| row.facts.clone()).collect()
    }
}

pub fn decode_row<R: NativeRow>(row: R, database_oid: &str) -> Result<ActivityRecord<R>> {
    let facts = ActivityRow::decode(&row, database_oid)?.map(ActivityRow::into_point_with_locks).transpose()?;
    Ok(ActivityRecord { facts, row, sql: None })
}
pub async fn observe_complete<R, F>(
    database_oid: &str,
    limit: usize,
    query: impl FnOnce(usize) -> F,
) -> Result<ActivityFrame<R>>
where
    R: NativeRow,
    F: Future<Output = Result<Vec<R>>>,
{
    let read = family_knowledge::activity_point::acquire_with_locks(database_oid, limit, query).await?;
    if read.limited {
        return Err(CollectionStop::RowLimit.error());
    }
    let records = read.records.into_iter().map(|(row, facts)| ActivityRecord { facts, row, sql: None }).collect();
    Ok(ActivityFrame { at: read.observed_at, records, locks: vec![] })
}
pub fn selector(record: &ActivityRecord<impl NativeRow>) -> Result<activity::DetailTarget> {
    let facts = record.facts.as_ref().ok_or_else(invalid)?;
    activity::detail_target(&facts.key, record.row.value("query_start").flatten())
}

pub async fn enrich_for<R, F>(
    frame: &mut ActivityFrame<R>,
    selected: &BTreeSet<ActivityKey>,
    max_sql_bytes: usize,
    include_idle: bool,
    grammar: &GrammarProfile,
    query: impl FnOnce(String, usize) -> F,
) -> Result<ActivityDetailStatus>
where
    R: NativeRow,
    F: Future<Output = Result<Vec<R>>>,
{
    let targets = frame
        .records
        .iter()
        .filter(|row| {
            row.facts
                .as_ref()
                .is_some_and(|facts| selected.contains(&facts.key) && (include_idle || facts.key.request.is_some()))
        })
        .map(selector)
        .collect::<Result<Vec<_>>>()?;
    if targets.is_empty() {
        return Ok(ActivityDetailStatus::NotNeeded);
    }
    let by_pid = activity::acquire_details(&targets, max_sql_bytes, query).await?;
    for record in &mut frame.records {
        let Some(facts) = record.facts.as_mut().filter(|facts| selected.contains(&facts.key)) else {
            continue;
        };
        let pid = facts.key.session.id.parse::<u64>().map_err(|_| invalid())?;
        if let Some(detail) = by_pid.get(&pid) {
            record.sql = detail.text().map(str::to_owned);
            if facts.key.request.is_some() {
                facts.statement = detail.payload(grammar);
            }
        }
    }
    Ok(ActivityDetailStatus::Collected)
}

pub fn project(record: &ActivityRecord<impl NativeRow>, leading_keyword: fn(&str) -> Option<String>) -> Session {
    let row = &record.row;
    let text = |alias| row.value(alias).flatten();
    let number = |alias| text(alias)?.trim().parse::<f64>().ok().filter(|value| value.is_finite());
    let active = text("state") == Some("active");
    Session {
        resource_usage: None,
        progress_eligible: None,
        sql_context: None,
        activity_key: None,
        action_target: None,
        id: text("pid").unwrap_or_default().into(),
        user: text("username").map(str::to_owned),
        application: text("application_name").map(str::to_owned).filter(|value| !value.is_empty()),
        host: text("host").map(str::to_owned),
        database: text("database").map(str::to_owned),
        command: if active {
            record.sql.as_deref().and_then(leading_keyword).map(|value| value.to_uppercase())
        } else {
            None
        },
        wait: if active { activity::native_wait(row) } else { None },
        waiting_on_lock: activity::waiting_on_lock(row),
        wait_resources: None,
        wait_ms: record
            .facts
            .as_ref()
            .and_then(|facts| facts.wait.as_ref())
            .and_then(|wait| wait.elapsed_ms.as_ref())
            .and_then(|value| value.parse().ok()),
        blocked_by: record
            .facts
            .as_ref()
            .and_then(|facts| facts.wait.as_ref())
            .and_then(|wait| wait.owners.first())
            .and_then(|owner| match owner {
                ActivityWaitOwner::Session { id, .. } => Some(id.clone()),
                _ => None,
            }),
        elapsed_ms: number(if active { "elapsed_ms" } else { "idle_ms" }),
        transaction_ms: number("transaction_ms"),
        cpu_ms: None,
        reads: None,
        sql: record.sql.clone(),
        state: text("state").unwrap_or_default().into(),
    }
}

pub struct LiveSessions {
    pub taken_at: String,
    pub sessions: Vec<Session>,
    pub unqualified_owners: Vec<String>,
    pub locks: Vec<LockWait<PostgresLockPoint>>,
    pub session_actions: Vec<culprit_model::SessionAction>,
}

/// Active PostgreSQL backend wait bucket parsed from `"wait_event_type: wait_event"` (or `"CPU"` when none).
#[derive(Clone, Debug, PartialEq)]
pub struct ActiveWait {
    pub category: String,
    pub wait_type: Option<String>,
    pub tasks: f64,
}

/// Aggregate active PostgreSQL backend waits and sort descending by task count.
pub fn active_waits(sessions: &[Session]) -> Vec<ActiveWait> {
    let mut waits: Vec<ActiveWait> = Vec::new();
    for session in sessions.iter().filter(|s| s.state == "active") {
        let category = session.wait.as_deref().and_then(|w| w.split(':').next()).unwrap_or("CPU").to_string();
        let wait_type = session.wait.as_deref().and_then(|w| w.split_once(": ")).map(|(_, e)| e.to_string());
        match waits.iter_mut().find(|w| w.category == category && w.wait_type == wait_type) {
            Some(existing) => existing.tasks += 1.0,
            None => waits.push(ActiveWait { category, wait_type, tasks: 1.0 }),
        }
    }
    waits.sort_by(|a, b| b.tasks.total_cmp(&a.tasks));
    waits
}

impl LiveSessions {
    pub fn active_waits(&self) -> Vec<ActiveWait> {
        active_waits(&self.sessions)
    }
}

pub const BLOCKING_SOURCE: &str = "postgres-blocking";
pub struct BlockingRead {
    pub frame: culprit_protocol::activity::ActivityFrame<BackendPoint>,
    pub outcome: culprit_protocol::request_work::FocusedRequestOutcome,
    pub request_end: culprit_model::identity::BlockingRequestState,
    pub closure: culprit_protocol::activity::BlockingClosureDescription,
    pub maintenance: Option<Box<crate::maintenance_progress::PostgresMaintenanceProgressObservation>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(state: &str, wait: Option<&str>) -> Session {
        Session {
            id: "101".into(),
            user: None,
            application: None,
            host: None,
            database: Some("app".into()),
            state: state.into(),
            command: None,
            waiting_on_lock: None,
            wait: wait.map(str::to_owned),
            wait_ms: None,
            wait_resources: None,
            blocked_by: None,
            elapsed_ms: None,
            transaction_ms: None,
            cpu_ms: None,
            reads: None,
            sql: None,
            sql_context: None,
            activity_key: None,
            action_target: None,
            resource_usage: None,
            progress_eligible: None,
        }
    }

    #[test]
    fn active_waits_filters_active_backends_splits_wait_events_defaults_cpu_and_sorts_by_tasks() {
        let sessions = vec![
            session("idle", Some("Client: ClientRead")),
            session("active", Some("Lock: relation")),
            session("active", None),
            session("active", Some("Lock: relation")),
            session("active", Some("IO: DataFileRead")),
        ];
        assert_eq!(
            active_waits(&sessions),
            vec![
                ActiveWait { category: "Lock".into(), wait_type: Some("relation".into()), tasks: 2.0 },
                ActiveWait { category: "CPU".into(), wait_type: None, tasks: 1.0 },
                ActiveWait { category: "IO".into(), wait_type: Some("DataFileRead".into()), tasks: 1.0 },
            ]
        );
    }
}
