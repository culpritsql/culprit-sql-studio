//! Bind the shared native activity read to the current session and capture envelopes.
use crate::{Result, Session, dialect::GrammarProfile, telemetry::*};
use culprit_postgres_knowledge::family::activity::{self, ActivityRow};
use culprit_protocol::NativeRow;
use std::{collections::BTreeSet, future::Future};

fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}

pub struct ActivityRecord<R> {
    pub facts: Option<ActivityObservation>,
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
    pub locks: Vec<culprit_core::LockWait>,
}

pub struct BaselineFrame<R> {
    pub frame: ActivityFrame<R>,
    pub native_rows: u32,
    pub limited: bool,
}

impl<R: NativeRow> ActivityFrame<R> {
    pub fn observations(&self) -> Vec<ActivityObservation> {
        self.records.iter().filter_map(|row| row.facts.clone()).collect()
    }
    pub fn fully_visible_for(&self, database_oid: &str) -> bool {
        self.records
            .iter()
            .filter(|row| row.row.value("database_oid").flatten() == Some(database_oid))
            .all(|row| row.facts.is_some() && row.row.value("state").flatten() != Some("disabled"))
    }
}

pub fn decode_row<R: NativeRow>(row: R, database_oid: &str) -> Result<ActivityRecord<R>> {
    let actor = ActivityRow::decode(&row, database_oid)?;
    bind(row, actor)
}

fn bind<R>(row: R, actor: Option<ActivityRow>) -> Result<ActivityRecord<R>> {
    let facts = actor.map(bind_actor).transpose()?;
    Ok(ActivityRecord { facts, row, sql: None })
}

pub fn bind_actor(actor: ActivityRow) -> Result<ActivityObservation> {
    let statement_identity = actor.statement_identity();
    let idle = actor.key.request.is_none();
    let scope =
        if actor.session_database { ActivityScopeBasis::SessionDatabase } else { ActivityScopeBasis::OtherDatabase };
    let (elapsed_ms, last_request_age_ms) = if idle { (None, actor.elapsed_ms) } else { (actor.elapsed_ms, None) };
    let observation = ActivityObservation {
        session_context: Some(Box::new(ActivitySessionContext {
            lifecycle: PostgresSessionContext::lifecycle(idle),
            login_age_ms: None,
            last_request_end_age_ms: None,
            client_library: None,
            client_process_id: None,
            native: Some(Box::new(SessionNativeContext::Postgres(PostgresSessionContext {
                database_oid: actor.database_oid,
                database_name: actor.database.clone(),
                backend_type: actor.backend_type,
            }))),
        })),
        waiting_on_lock: actor.waiting_on_lock,
        blocking_status: ActivityBlockingStatus::Known,
        key: actor.key,
        idle,
        scope,
        state: actor.state,
        database: actor.database,
        command: None,
        last_request_age_ms,
        open_transactions: Some(u32::from(actor.open_transaction)),
        elapsed_ms,
        transaction_age_ms: actor.transaction_ms,
        session_counters: ActivityCounters::default(),
        request_counters: (!idle).then(ActivityCounters::default),
        wait: actor.wait.map(|native_type| ActivityWait {
            class: None,
            identified_resources: vec![],
            resources: None,
            native_type: Some(native_type),
            elapsed_ms: None,
            owners: vec![],
        }),
        query_hash: actor.query_id,
        statement_identity,
        client: Some(ActivityClient { application: actor.application_name, user: actor.username, host: actor.host }),
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
    };
    observation.is_valid().then_some(observation).ok_or_else(invalid)
}

pub async fn observe<R, F>(database_oid: &str, limit: usize, query: impl FnOnce(usize) -> F) -> Result<BaselineFrame<R>>
where
    R: NativeRow,
    F: Future<Output = Result<Vec<R>>>,
{
    let read = activity::acquire(database_oid, limit, query).await?;
    let records = read.rows.into_iter().map(|(row, actor)| bind(row, actor)).collect::<Result<Vec<_>>>()?;
    ActivityEvidence::validate(&records.iter().filter_map(|row| row.facts.clone()).collect::<Vec<_>>())?;
    Ok(BaselineFrame {
        frame: ActivityFrame { at: read.observed_at, records, locks: vec![] },
        native_rows: read.native_rows,
        limited: read.limited,
    })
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
    let read = observe(database_oid, limit, query).await?;
    if read.limited { Err(CollectionStop::RowLimit.error()) } else { Ok(read.frame) }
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
