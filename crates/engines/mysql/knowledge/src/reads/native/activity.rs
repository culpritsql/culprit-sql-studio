//! Current foreground metadata and who has a transaction open or waits for a row. No SQL text precedes baseline persistence.
//! For whom somebody waits is the last question of a poll. It's only asked if somebody does, and never as all pairs of a queue.
use super::*;
use crate::reads::session::Value;
use crate::{
    activity::{
        ActivityRow, LEFT_OPEN_SESSIONS, LOCK_WAITING_SESSIONS, OWN_PAUSE_STATE, RUNNING_SESSIONS, SESSIONS,
        WAITING_SESSIONS, can_have_worked_before, waits_for_metadata,
    },
    innodb_transactions::{
        LOCK_WAIT, OpenTransaction,
        gaps::{self, EarlierPolls, ListGap, UnlistedWaits},
    },
    metadata_locks::MysqlMetadataLockPoint,
    session_context::MysqlSessionContext,
};
use culprit_model::{
    ActivityKey, ActivityScopeBasis, ClientName, Counter, ErrorCode, NativeActivityIdentity, StateSourceCoverage,
    UtcInstant,
    coverage::{HiddenRows, SourcePart, UnfitRow, UnfitRows, UnreadAnswer, WhyPartial},
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
    time::canonical_time,
};
use culprit_protocol::{
    CollectionBudget, CollectionStop,
    activity::{
        ActivityBlockingStatus, ActivityCounters, ActivityWait, ActivityWaitClass, CountedSessions,
        MAX_ACTIVITY_NATIVE_ROWS, PreviousRequest, fitting_rows,
    },
};
use row_waits::{RowWaits, TooMany, Waiter};
use std::collections::BTreeMap;
use table_waits::TableWaits;
#[cfg(any(test, feature = "native-test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

pub mod client_waits;
pub mod payload;
pub mod row_waits;
pub mod table_waits;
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
    /// What the poll still has to ask.
    pub open_questions: OpenQuestions,
}

/// For whom those wait who wait for a lock, and who waits for a client.
pub struct OpenQuestions {
    tables: TableWaits,
    rows: RowWaits,
}

/// What the rows of a poll don't say themselves about its questions.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Answered {
    /// Why nobody knows for whom somebody waits that waits for a lock.
    pub unread_blockers: Vec<UnreadAnswer>,
    pub clients: client_waits::Answered,
}

impl OpenQuestions {
    /// Names them in the `rows` of the poll, which the server had so many `sessions` for. Says why for each question
    /// without an answer.
    ///
    /// One query answers it for everybody who waits for a table, so that comes first.
    pub async fn ask<R: QueryRead>(
        self,
        reader: &mut R,
        meta: &metadata::Metadata,
        earlier: &mut EarlierPolls,
        rows: &mut [MysqlActivityPoint],
        sessions: u32,
    ) -> Answered {
        let of_tables = self.tables.ask(reader, meta, rows).await;
        let of_rows = self.rows.ask(reader, meta, earlier, rows, sessions).await;
        let clients = client_waits::ask(reader, &meta.connection, rows).await;
        Answered { unread_blockers: of_tables.into_iter().chain(of_rows).collect(), clients }
    }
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
    let (rows, hidden) = sessions(reader, meta, limit + 1).await?;
    let sees_every_session = hidden.is_none();
    if rows.len() > limit + 1 {
        return Err(invalid());
    }
    let at =
        rows.first().map(|row| text(row, "observed_at")).transpose()?.unwrap_or_else(|| meta.connection.at.clone());
    let at = canonical_time(&at)?;
    let can_ask_threads = gaps::can_ask_threads(server.flavor, &server.version);
    let unlisted = if can_ask_threads {
        unlisted_waiters(reader, rows.get(..limit).unwrap_or(&rows), &mut earlier.unlisted).await?
    } else {
        // Whoever is missing in the list seems to run. So this poll doesn't show that a wait is over.
        let gap = rows.first().map(ListGap::of).transpose()?.flatten();
        let stopped = gap.map(|gap| match gap {
            ListGap::Cut { .. } => CollectionStop::SourceUnavailable,
            ListGap::LeftOut { .. } => CollectionStop::Pressure,
        });
        UnlistedWaiters { stopped, ..UnlistedWaiters::default() }
    };
    let (mut seen, mut unfit, mut wrong) = (Vec::new(), Vec::new(), None);
    for row in rows.iter().take(limit) {
        if row.native_text("db")?.as_deref() != Some(meta.connection.database_name.as_str())
            || row.native_text("thread_type")?.as_deref() != Some("FOREGROUND")
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        if canonical_time(&text(row, "observed_at")?)? != at {
            return Err(invalid());
        }
        match census_row(row, &meta.connection.database_name, instrumented, &at) {
            Ok((session, transaction)) => seen.push((row, session, transaction)),
            Err(error) => {
                UnfitRows::record(&mut unfit, UnfitRow::Impossible);
                wrong.get_or_insert(error);
            }
        }
    }
    if let Some(error) = wrong.filter(|_| seen.is_empty()) {
        return Err(error);
    }
    // Each thread has a higher number than those before it.
    let by_age = |one: &str, other: &str| (one.len(), one).cmp(&(other.len(), other));
    let fitting = fitting_rows(seen, |(_, session, _)| session.as_ref(), by_age)?;
    fitting.unfit.into_iter().for_each(|rows| rows.add_to(&mut unfit));
    let mut observations = Vec::new();
    let (mut waiters, mut of_tables) = (Vec::new(), Vec::new());
    let mut fully_represented = true;
    for (row, session, transaction) in fitting.rows {
        let Some(mut observation) = session else {
            fully_represented = false;
            continue;
        };
        let unlisted = unlisted.threads.get(&integer(row, "thread_id")?);
        if unlisted.is_some() {
            wait_for_a_row(&mut observation);
        }
        let listed = transaction.filter(|transaction| transaction.waits_for_a_row);
        if unlisted.is_some() || listed.is_some() {
            let listed = listed.and_then(|transaction| transaction.id?.parse().ok());
            waiters.push(Waiter { at: observations.len(), transaction: unlisted.copied().or(listed) });
        } else if observation.waiting_on_lock == Some(true) && waits_for_metadata(&observation.state) {
            of_tables.push(observations.len());
        }
        fully_represented &=
            observation.idle || observation.key.request.is_some() || instrumented && has_just_ended(row, &observation)?;
        observations.push(observation);
    }
    let surplus = rows.first().map(gaps::surplus).transpose()?.flatten();
    // MySQL 8 was asked about everybody whom its list can lack.
    let lists_everybody = surplus.is_some_and(|surplus| surplus == 0 || can_ask_threads && !unlisted.missing);
    if sees_every_session && instrumented && lists_everybody && unlisted.stopped.is_none() {
        // Whoever waits in `GET_LOCK()` isn't called blocked here, but doesn't run on either.
        let runs_on = |row: &&mut MysqlActivityPoint| {
            row.waiting_on_lock != Some(true) && !crate::activity::waits_for_the_application(&row.state)
        };
        observations.iter_mut().filter(runs_on).for_each(|row| row.blocking_status = ActivityBlockingStatus::Known);
    }
    let too_many = rows.first().map(ListGap::too_many).transpose()?.flatten();
    // MySQL 8 always makes its list, so only a login that may not see it does without.
    let too_many = too_many.filter(|_| !can_ask_threads || !sees_every_session);
    let too_many = too_many.map(|waiting| TooMany { waiting, may_ask: sees_every_session });
    let limited = rows.len() > limit;
    let complete = sees_every_session && instrumented && fully_represented && !limited && unlisted.stopped.is_none();
    let part = if limited {
        Some(SourcePart::FirstRows { of: None })
    } else if unlisted.stopped == Some(CollectionStop::Pressure) {
        Some(SourcePart::Because(WhyPartial::TooCostly))
    } else {
        (!complete && sees_every_session).then_some(SourcePart::Because(WhyPartial::LeftOut))
    };
    let mut coverage = StateSourceCoverage::collected(SOURCE.into(), observations.len() as u32)
        .with_part(part)
        .without_hidden(hidden)
        .with_unfit_rows(unfit);
    if !limited {
        coverage.stopped = unlisted.stopped.or((!complete).then_some(CollectionStop::SourceUnavailable));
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
    let every_session = sees_every_session && !limited && observations.len() == rows.len();
    if unlisted.missing || unlisted.stopped.is_some() {
        // Who waits and who has a transaction open comes from the list, so the server's counts have the same gap.
        counted = CountedSessions::default();
    }
    if counted.is_empty() && every_session && unlisted.stopped.is_none() {
        counted = CountedSessions::of_all(&observations);
    }
    let open_questions = OpenQuestions { tables: TableWaits::new(of_tables), rows: RowWaits::new(waiters, too_many) };
    Ok(Frame { observations, native_rows, counted, at, coverage, open_questions })
}

/// How many requests are asked at most whether they wait after all. That's 60 ms of CPU for the server.
pub(crate) const ASKED_AGAIN: usize = 20;
/// A shorter wait is no news, and on a busy server somebody nearly always waits for so long.
const ASKED_AGAIN_AFTER_PS: u64 = 1_000_000_000_000;

/// The threads that wait for a row although the list of InnoDB's transactions doesn't have them.
#[derive(Default)]
struct UnlistedWaiters {
    /// Each with the transaction in which it waits.
    threads: BTreeMap<u64, u64>,
    /// The server counts more waits than it lists.
    missing: bool,
    /// Why somebody else of these sessions can wait unseen for longer than a second.
    stopped: Option<CollectionStop>,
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
            && statement_number(row)?.is_some()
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
    let stopped = (asked.len() > ASKED_AGAIN).then_some(CollectionStop::SourceUnavailable);
    asked.truncate(ASKED_AGAIN);
    if asked.is_empty() {
        return Ok(UnlistedWaiters { missing: true, ..UnlistedWaiters::default() });
    }
    let threads: Vec<_> = asked.iter().map(|(_, thread)| Value::UInt(*thread)).collect();
    let sql = gaps::waiting_threads_query(threads.len());
    let answers = reader.read(&sql, threads, asked.len()).await?;
    let mut threads = BTreeMap::new();
    for answer in &answers {
        if let Some(transaction) = answer.unsigned("waits")? {
            threads.insert(integer(answer, "thread_id")?, transaction);
        }
    }
    earlier.asked(!threads.is_empty());
    Ok(UnlistedWaiters { threads, missing: true, stopped })
}

/// How long the server may take from its list of sessions to its list of statements.
const BETWEEN_THE_LISTS_SECONDS: u64 = 1;

/// Whether the statement of a session that seems to run ended while the server made its two lists. Nothing is missing then:
/// the session ran nothing. A server with many short statements has such a session in nearly every poll, so without this no
/// poll there could show that a wait is over. Whoever runs for longer has a statement that the server doesn't record.
fn has_just_ended(row: &Rec, observation: &MysqlActivityPoint) -> Result<bool> {
    let is_recorded = row.native_text("instrumented")?.as_deref() == Some("YES");
    let is_new = row.unsigned("seconds")?.is_some_and(|seconds| seconds <= BETWEEN_THE_LISTS_SECONDS);
    Ok(is_recorded && is_new && observation.wait.is_none())
}

/// Since when isn't known: only the list of the transactions has that.
fn wait_for_a_row(observation: &mut MysqlActivityPoint) {
    observation.waiting_on_lock = Some(true);
    observation.wait = Some(wait_without_a_time(LOCK_WAIT));
}

fn wait_without_a_time(name: &str) -> ActivityWait<MysqlMetadataLockPoint> {
    ActivityWait {
        native_type: Some(name.to_owned()),
        elapsed_ms: None,
        class: None,
        identified_resources: vec![],
        owners: vec![],
        resources: None,
    }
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

/// The session that a row is about, if it says enough, and the transaction that it has open.
fn census_row(
    row: &Rec,
    database: &str,
    instrumented: bool,
    at: &str,
) -> Result<(Option<MysqlActivityPoint>, Option<OpenTransaction>)> {
    let session = decode(row, database, instrumented)?;
    if let Some(session) = &session {
        validate_census_row(row, session, database, at)?;
    }
    Ok((session, OpenTransaction::from_native(row)?))
}

/// The census query has the name of its database and the thread generation. Selected participant reads use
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

pub fn target_query(flavor: crate::reads::Flavor) -> String {
    selected_request_query(flavor, "t.PROCESSLIST_INFO AS info", 1)
}

/// The columns with the database of a session and of what it runs.
pub(in crate::reads) const DATABASES: &[&str] = &["db", "request_db"];

/// The sessions, and whether the server left out those of others. It refuses its list of transactions to a login without
/// the right to see every session, so where nobody knows whether the login has it, that answer says it.
async fn sessions<R: QueryRead>(
    reader: &mut R,
    meta: &metadata::Metadata,
    limit: usize,
) -> Result<(Vec<Rec>, Option<HiddenRows>)> {
    let limit_for_sql = u32::try_from(limit).map_err(|_| invalid())?;
    let server = &meta.connection;
    let database = server.names().listed()?;
    let sql = |transactions| {
        let statement =
            crate::activity::instrumented_query(server.flavor, &server.version, limit_for_sql, transactions);
        crate::activity::of_database(&statement, database)
    };
    let of_the_catalog = |mut rows: Vec<Rec>| server.names().as_in_the_catalog(&mut rows, DATABASES).map(|()| rows);
    let mut hidden = meta.hidden_sessions();
    if !matches!(hidden, Some(HiddenRows::Lacks(_))) {
        match (reader.read(&sql(true)?, vec![], limit).await, hidden) {
            (Err(error), Some(HiddenRows::NotKnown(right))) if error.code == ErrorCode::PermissionDenied => {
                hidden = Some(HiddenRows::Lacks(right));
            }
            (answer, _) => return Ok((of_the_catalog(answer?)?, None)),
        }
    }
    Ok((of_the_catalog(reader.read(&sql(false)?, vec![], limit).await?)?, hidden))
}

/// The number of the statement that the session runs or ran last.
///
/// The server gives the memory of ended sessions to new ones. Until the new one has sent something, the last statement of
/// the old one still stands there. If MySQL 8 looks it up by the thread, it finds it for the new session, and only the
/// thread in the row itself says whose it is.
pub(in crate::reads) fn statement_number(row: &Rec) -> Result<Option<u64>> {
    let is_its_own = row.unsigned("statement_thread_id")? == row.unsigned("thread_id")?;
    Ok(row.unsigned("event_id")?.filter(|_| is_its_own))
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
        if statement_number(row)?.is_none() || row.unsigned("end_event_id")?.is_none() {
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
    let event = statement_number(row)?;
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
    let statement_event = row.native_text("statement_event")?.filter(|_| request.is_some());
    let transaction = OpenTransaction::from_native(row)?;
    let row_wait = transaction.as_ref().filter(|transaction| transaction.waits_for_a_row);
    let lock_wait = waiting_on_lock(Some(&state), row_wait.is_some());
    let (native_wait, wait_elapsed) = match row_wait {
        Some(transaction) => (LOCK_WAIT.to_owned(), transaction.row_wait_ms),
        None if lock_wait.is_some() => {
            let seconds =
                row.unsigned("seconds")?.filter(|_| !can_have_worked_before(&state, statement_event.as_deref()));
            (state.clone(), seconds.and_then(|seconds| seconds.checked_mul(1000)).map(Counter::new))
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
        query_hash: row.native_text("query_hash")?.filter(|_| event.is_some()),
        statement_identity,
        code: None,
        client: Some(ActivityClient {
            application: None,
            user: row.native_text("user_name")?.map(ClientName::from),
            host: row.native_text("host")?.map(ClientName::from),
        }),
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        previous: None,
        statement_maintenance: statement_event
            .and_then(|event| crate::activity::maintenance_event(&event))
            .map(|kind| culprit_model::StatementMaintenance::Maintenance { kind }),
    };
    if !observation.is_valid() {
        return Err(invalid());
    }
    Ok(Some(observation))
}
