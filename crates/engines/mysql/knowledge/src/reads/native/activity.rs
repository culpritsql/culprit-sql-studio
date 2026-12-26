//! Current foreground metadata and who has a transaction open or waits for a row. No SQL text and no walk over the locks
//! precedes baseline persistence.
use super::*;
use crate::reads::{Flavor, capture::recipes::rights::PROCESS, session::Value};
use crate::{
    activity::{
        ActivityRow, LEFT_OPEN_SESSIONS, LOCK_WAITING_SESSIONS, OWN_PAUSE_STATE, RUNNING_SESSIONS, SESSIONS,
        WAITING_SESSIONS,
    },
    innodb_transactions::{
        LOCK_WAIT, OpenTransaction,
        gaps::{self, CutList, EarlierPolls, UnlistedWaits},
    },
    session_context::MysqlSessionContext,
};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, ClientName, Counter, NativeActivityIdentity, SourceFailure, StateSourceCoverage,
    UtcInstant,
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
    time::canonical_time,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop,
    activity::{
        ActivityBlockingStatus, ActivityCounters, ActivityIndex, ActivityWait, ActivityWaitClass, CountedSessions,
        MAX_ACTIVITY_NATIVE_ROWS, PreviousRequest,
    },
};
use std::collections::BTreeSet;
#[cfg(any(test, feature = "native-test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

pub mod payload;
pub use crate::activity::{
    MysqlActivityPoint, SOURCE, selected_participants_query, selected_request_query, waiting_on_lock,
};

pub struct Frame {
    pub observations: Vec<MysqlActivityPoint>,
    pub native_rows: u32,
    /// How many of them were of each kind. Empty if the server didn't show who has a transaction open, or if a release
    /// that can't count them had more sessions than the read has.
    pub counted: CountedSessions,
    pub at: String,
    pub coverage: StateSourceCoverage,
}
pub async fn observe<R: QueryRead>(
    reader: &mut R,
    meta: &metadata::Metadata,
    budget: &CollectionBudget,
    earlier: &mut EarlierPolls,
) -> Result<Frame> {
    meta.connection.require_performance_schema()?;
    let instrumented = instrumentation_enabled(reader).await?;
    let limit = budget.max_snapshot_rows as usize;
    let server = &meta.connection;
    let without_list = meta.process_wide && does_without_list(reader, server.flavor, &mut earlier.cut).await?;
    let rows = sessions(reader, meta, meta.process_wide && !without_list, limit + 1).await?;
    if rows.len() > limit + 1 {
        return Err(invalid());
    }
    let at =
        rows.first().map(|row| text(row, "observed_at")).transpose()?.unwrap_or_else(|| meta.connection.at.clone());
    let at = canonical_time(&at)?;
    let mut unlisted = UnlistedWaiters::default();
    if gaps::can_ask_threads(server.flavor, &server.version) {
        unlisted = unlisted_waiters(reader, rows.get(..limit).unwrap_or(&rows), &mut earlier.unlisted).await?;
    } else if without_list || rows.first().map(|row| earlier.cut.look_at(row)).transpose()?.unwrap_or(false) {
        unlisted.are_known = false;
    }
    let mut observations = Vec::new();
    let mut fully_represented = true;
    for row in rows.iter().take(limit) {
        if row.native_text("db")?.as_deref() != Some(meta.connection.database_name.as_str())
            || row.native_text("thread_type")?.as_deref() != Some("FOREGROUND")
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        if canonical_time(&text(row, "observed_at")?)? != at {
            return Err(invalid());
        }
        if let Some(mut observation) = decode(row, &meta.connection.database_name, instrumented)? {
            if unlisted.threads.contains(&integer(row, "thread_id")?) {
                wait_for_a_row(&mut observation);
            }
            validate_census_row(row, &observation, &meta.connection.database_name, &at)?;
            fully_represented &= observation.idle || observation.key.request.is_some();
            observations.push(observation);
        } else {
            fully_represented = false;
        }
    }
    ActivityIndex::new(&observations)?;
    let limited = rows.len() > limit;
    let complete = meta.process_wide && instrumented && fully_represented && !limited && unlisted.are_known;
    let mut coverage = StateSourceCoverage::observed(SOURCE.into(), observations.len() as u32, complete);
    if !meta.process_wide {
        coverage = coverage.with_failure(Some(SourceFailure::missing(PROCESS)));
    }
    if limited || !unlisted.are_known {
        coverage.stopped = Some(CollectionStop::RowLimit);
    } else if !complete {
        coverage.stopped = Some(CollectionStop::SourceUnavailable);
    }
    let native_rows = native_rows(&rows)?;
    let of_a_kind = |column| -> Result<Option<u32>> { Ok(counted(&rows, column)?.map(|rows| rows.min(native_rows))) };
    let mut counted = CountedSessions {
        waiting_for_lock: of_a_kind(LOCK_WAITING_SESSIONS)?,
        waiting: of_a_kind(WAITING_SESSIONS)?,
        running: of_a_kind(RUNNING_SESSIONS)?,
        idle_in_transaction: of_a_kind(LEFT_OPEN_SESSIONS)?,
    };
    // With every session here, its rows are as good as the server's own count.
    let every_session = meta.process_wide && !limited && observations.len() == rows.len();
    if unlisted.missing || !unlisted.are_known {
        // Who waits and who has a transaction open comes from the list, so the server's counts have the same gap.
        counted = CountedSessions::default();
    }
    if counted.is_empty() && every_session && unlisted.are_known {
        counted = CountedSessions::of_all(&observations);
    }
    Ok(Frame { observations, native_rows, counted, at, coverage })
}

/// How many requests are asked at most whether they wait after all. That's 60 ms of CPU for the server.
pub(crate) const ASKED_AGAIN: usize = 20;
/// A shorter wait is no news, and on a busy server somebody nearly always waits for so long.
const ASKED_AGAIN_AFTER_PS: u64 = 1_000_000_000_000;

/// The threads that wait for a row although the list of InnoDB's transactions doesn't have them.
struct UnlistedWaiters {
    threads: BTreeSet<u64>,
    /// The server counts more waits than it lists.
    missing: bool,
    /// Whether nobody else of these sessions can wait unseen for longer than a second.
    are_known: bool,
}

impl Default for UnlistedWaiters {
    fn default() -> Self {
        Self { threads: BTreeSet::new(), missing: false, are_known: true }
    }
}

/// Whether this poll does without the list, because the last one was cut and the queue is still too long for it.
async fn does_without_list<R: QueryRead>(reader: &mut R, flavor: Flavor, list: &mut CutList) -> Result<bool> {
    if !list.was_cut() {
        return Ok(false);
    }
    let waits = reader.read(&gaps::waits_now_query(flavor), vec![], 1).await?;
    Ok(!list.is_read_again(waits.first().ok_or_else(invalid)?)?)
}

/// Asks the requests that have run longest and don't seem to wait, but only if the server counts more waits than it lists.
///
/// The counter is for the whole server, so whoever waits can be in another database. Only the answer says who it is.
async fn unlisted_waiters<R: QueryRead>(
    reader: &mut R,
    rows: &[Rec],
    earlier: &mut UnlistedWaits,
) -> Result<UnlistedWaiters> {
    if !rows.first().map(|row| earlier.has_to_ask(row)).transpose()?.unwrap_or(false) {
        return Ok(UnlistedWaiters::default());
    }
    let mut asked = Vec::new();
    for row in rows {
        let runs = row.native_text("command")?.is_some_and(|command| command != "Sleep")
            && row.unsigned("event_id")?.is_some()
            && row.unsigned("end_event_id")?.is_none();
        let transaction = OpenTransaction::from_native(row)?;
        let waits = transaction.is_some_and(|transaction| transaction.waits_for_a_row)
            || waiting_on_lock(row.native_text("state")?.as_deref(), false).is_some();
        let elapsed = row.unsigned("elapsed_ps")?.filter(|elapsed| *elapsed >= ASKED_AGAIN_AFTER_PS);
        if let (true, false, Some(elapsed), Some(thread)) = (runs, waits, elapsed, row.unsigned("thread_id")?) {
            asked.push((elapsed, thread));
        }
    }
    asked.sort_unstable_by_key(|(elapsed, thread)| (std::cmp::Reverse(*elapsed), *thread));
    let are_known = asked.len() <= ASKED_AGAIN;
    asked.truncate(ASKED_AGAIN);
    if asked.is_empty() {
        return Ok(UnlistedWaiters { missing: true, ..UnlistedWaiters::default() });
    }
    let threads: Vec<_> = asked.iter().map(|(_, thread)| Value::UInt(*thread)).collect();
    let sql = gaps::waiting_threads_query(threads.len());
    let answers = reader.read(&sql, threads, asked.len()).await?;
    let mut threads = BTreeSet::new();
    for answer in &answers {
        if answer.unsigned("waits")?.is_some() {
            threads.insert(integer(answer, "thread_id")?);
        }
    }
    earlier.asked(!threads.is_empty());
    Ok(UnlistedWaiters { threads, missing: true, are_known })
}

/// Since when isn't known: only the list of the transactions has that.
fn wait_for_a_row(observation: &mut MysqlActivityPoint) {
    observation.waiting_on_lock = Some(true);
    observation.wait = Some(ActivityWait {
        native_type: Some(LOCK_WAIT.to_owned()),
        elapsed_ms: None,
        class: None,
        identified_resources: vec![],
        owners: vec![],
        resources: None,
    });
}

/// A count of the server over all its sessions. It's the same in every row.
fn counted(rows: &[Rec], column: &str) -> Result<Option<u32>> {
    let row = rows.first().filter(|row| row.has_column(column));
    row.map(|row| Ok(u32::try_from(integer(row, column)?).unwrap_or(u32::MAX))).transpose()
}

/// How many sessions the server had. A release that can't count them has at least the ones that it sent.
fn native_rows(rows: &[Rec]) -> Result<u32> {
    let counted = counted(rows, SESSIONS)?.unwrap_or(0).min(MAX_ACTIVITY_NATIVE_ROWS);
    Ok(counted.max(rows.len() as u32))
}

/// The census query has a database bind and thread generation. Selected participant reads use
/// the same native projection but can observe an unknown or different default database.
fn validate_census_row(row: &Rec, observation: &MysqlActivityPoint, database: &str, at: &str) -> Result<()> {
    let count = |id: &str| id.parse::<u64>().map(Counter::new).map_err(|_| invalid());
    let request = observation.key.request.as_ref();
    let declared = ActivityRow {
        database: text(row, "db")?,
        session_id: count(&observation.key.session.id)?,
        native_thread_id: Some(count(&observation.key.session.generation)?),
        event_id: request.map(|value| count(&value.id)).transpose()?,
        timer_start: request.map(|value| count(&value.generation)).transpose()?,
        observed_at: UtcInstant::parse(at)?,
        actor: observation.client.as_ref().and_then(|client| client.user.clone()),
        client: observation.client.as_ref().and_then(|client| client.host.clone()),
        command: observation.command.clone().ok_or_else(invalid)?,
        state: Some(observation.state.clone()),
        elapsed_seconds: row.unsigned("seconds")?.map(Counter::new),
        transaction_ms: None,
        statement: None,
    };
    declared.valid_for(database, true).then_some(()).ok_or_else(invalid)
}

pub async fn instrumentation_enabled<R: QueryRead>(reader: &mut R) -> Result<bool> {
    Ok(consumers(reader, false).await?.statements)
}

pub use crate::activity::ActivityConsumers as Consumers;

pub async fn consumers<R: QueryRead>(reader: &mut R, stages: bool) -> Result<Consumers> {
    let limit = if stages { 5 } else { 4 };
    let rows = reader.read(crate::activity::consumers_query(stages), vec![], limit).await?;
    crate::activity::decode_consumers(&rows, stages)
}

pub fn target_query() -> String {
    selected_request_query("t.PROCESSLIST_INFO AS info", 1)
}

async fn sessions<R: QueryRead>(
    reader: &mut R,
    meta: &metadata::Metadata,
    transactions: bool,
    limit: usize,
) -> Result<Vec<Rec>> {
    let limit_for_sql = u32::try_from(limit).map_err(|_| invalid())?;
    let server = &meta.connection;
    let sql = crate::activity::instrumented_query(server.flavor, &server.version, limit_for_sql, transactions);
    reader.read(&sql, vec![Value::from(server.database_name.as_str())], limit).await
}

/// When a session that runs nothing began its last statement, and how long that took.
struct LastStatement {
    began_ms_ago: Counter,
    took_ms: Counter,
}

impl LastStatement {
    /// The server keeps the statement until the session sends the next one, and it counts the seconds of the state "Sleep"
    /// from the start of what the session sent last. Checked on MySQL 8.4 and MariaDB 11.8.
    fn from_native(row: &Rec) -> Result<Option<Self>> {
        if row.unsigned("event_id")?.is_none() || row.unsigned("end_event_id")?.is_none() {
            return Ok(None);
        }
        let Some((seconds, picoseconds)) = row.unsigned("seconds")?.zip(row.unsigned("elapsed_ps")?) else {
            return Ok(None);
        };
        let (began_ms_ago, took_ms) = (seconds.saturating_mul(1_000), picoseconds / 1_000_000_000);
        // A statement that took longer than that isn't what the session sent last. Seconds are rounded.
        let is_the_last = took_ms <= began_ms_ago.saturating_add(1_000);
        Ok(is_the_last.then_some(Self { began_ms_ago: Counter::new(began_ms_ago), took_ms: Counter::new(took_ms) }))
    }
}

pub fn decode(row: &Rec, database: &str, instrumentation_enabled: bool) -> Result<Option<MysqlActivityPoint>> {
    let Some(command) = row.native_text("command")?.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let Some(session_id) = row.unsigned("id")? else {
        return Ok(None);
    };
    let Some(thread_id) = row.unsigned("thread_id")? else {
        return Ok(None);
    };
    if session_id == 0 || thread_id == 0 {
        return Ok(None);
    }
    let idle = command == "Sleep";
    let elapsed = row.unsigned("elapsed_ps")?;
    let event = row.unsigned("event_id")?;
    let started = row.unsigned("timer_start")?;
    let instrumented = instrumentation_enabled && row.native_text("instrumented")?.as_deref() == Some("YES");
    let last = if idle && instrumented { LastStatement::from_native(row)? } else { None };
    let request = if !idle && instrumented && row.unsigned("end_event_id")?.is_none() {
        event
            .zip(started)
            .map(|(id, generation)| NativeActivityIdentity { id: id.to_string(), generation: generation.to_string() })
    } else {
        None
    };
    let session = NativeActivityIdentity { id: session_id.to_string(), generation: thread_id.to_string() };
    let statement_identity =
        request.as_ref().and_then(|request| crate::activity::activity_statement_identity(&session, request));
    let state = row.native_text("state")?.filter(|value| !value.is_empty()).unwrap_or_else(|| command.clone());
    let transaction = OpenTransaction::from_native(row)?;
    let row_wait = transaction.as_ref().filter(|transaction| transaction.waits_for_a_row);
    let lock_wait = waiting_on_lock(Some(&state), row_wait.is_some());
    let (native_wait, wait_elapsed) = match row_wait {
        Some(transaction) => (LOCK_WAIT.to_owned(), transaction.row_wait_ms),
        None if lock_wait.is_some() => {
            let elapsed = row.unsigned("seconds")?.and_then(|seconds| seconds.checked_mul(1000)).map(Counter::new);
            (state.clone(), elapsed)
        }
        None => (state.clone(), None),
    };
    let pauses = lock_wait.is_none() && request.is_some() && state.eq_ignore_ascii_case(OWN_PAUSE_STATE);
    let mut native_context = MysqlSessionContext::from_native(row, request.is_some())?;
    native_context.last_statement_ms = last.as_ref().map(|last| last.took_ms);
    let request_db = native_context.request_schema.clone();
    let default_database = native_context.default_database.clone();
    let observation = MysqlActivityPoint {
        session_context: native_context,
        blocking_status: ActivityBlockingStatus::Unknown,
        last_request_age_ms: last.map(|last| last.began_ms_ago),
        transaction_age_ms: transaction.as_ref().and_then(|transaction| transaction.age_ms),
        open_transactions: transaction.as_ref().map(|_| 1),
        session_counters: ActivityCounters::default(),
        request_counters: request.as_ref().map(|_| ActivityCounters::default()),
        waiting_on_lock: request.as_ref().and(lock_wait),
        // A session can begin another transaction between two polls. A request has an identity of its own.
        key: ActivityKey {
            session,
            request: request.clone(),
            transaction: transaction.filter(|_| idle).and_then(|transaction| transaction.id),
        },
        idle,
        scope: if request.is_some() && request_db.as_deref() == Some(database) {
            ActivityScopeBasis::RequestDatabase
        } else {
            ActivityScopeBasis::SessionDatabase
        },
        state: state.clone(),
        database: if request.is_some() { request_db.or(default_database) } else { default_database },
        command: Some(command),
        elapsed_ms: if request.is_some() { elapsed.map(|value| Counter::new(value / 1_000_000_000)) } else { None },
        wait: (lock_wait.is_some() || pauses).then(|| ActivityWait {
            native_type: Some(native_wait),
            elapsed_ms: wait_elapsed,
            class: pauses.then_some(ActivityWaitClass::OwnPause),
            identified_resources: vec![],
            owners: vec![],
            resources: None,
        }),
        query_hash: row.native_text("query_hash")?,
        statement_identity,
        code: None,
        client: Some(ActivityClient {
            application: None,
            user: row.native_text("user_name")?.map(ClientName::from),
            host: row.native_text("host")?.map(ClientName::from),
        }),
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        previous: None,
        statement_maintenance: row
            .native_text("statement_event")?
            .filter(|_| request.is_some())
            .and_then(|event| crate::activity::maintenance_event(&event))
            .map(|kind| culprit_model::StatementMaintenance::Maintenance { kind }),
    };
    if !observation.is_valid() {
        return Err(invalid());
    }
    Ok(Some(observation))
}
