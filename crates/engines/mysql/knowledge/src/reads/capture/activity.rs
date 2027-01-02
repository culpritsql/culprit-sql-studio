//! The sessions of a database at one moment, and who waits for whom.
pub use crate::innodb_transactions::gaps::EarlierPolls;
use crate::{
    activity as sessions,
    capture_dataset::MysqlCaptureDataset,
    innodb_transactions::gaps,
    lock_capture::{self, RowLockList, table_queues::QUERIES as TABLE_QUEUES_QUERIES},
    own_scans::ServerAnalysis,
    read_request::A_DATABASE,
    reads::{
        Approval, DeclaredRecipe, OnStandby, OwnRead, ReadId, Recipe, Repeats, SharedRead,
        capture::{
            profile::{Approved, CaptureHost},
            recipes::{instrumented_context, rights::EVERY_SESSION, rows_and_sentinel},
        },
        native::{
            self,
            activity::{client_waits, unshown},
            metadata,
        },
        server_lists,
        session::{QUERIES_WITH_VALUES, QueryRead, SESSION_SETUP_QUERIES, SameConnection},
    },
};
use culprit_model::{MeasurementScope, Result, coverage::WhyPartial, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    CollectionBudget, CollectionStop, DatasetFields, RecipePurpose, TelemetryCollection,
    activity::{ActivityFrame, ActivityPopulation, ActivitySnapshotDescription, MOST_SESSIONS},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

pub struct Poll;

impl DeclaredRecipe for Poll {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.activity"),
        version: 6,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: EVERY_SESSION,
        limit: bounded_budget,
        statements: |server| {
            let mut statements = instrumented_context(server);
            let rows = rows_and_sentinel(bounded_budget)?;
            // Without the right PROCESS the server refuses its list of transactions, and the poll goes on without it.
            statements.extend(
                [true, false].map(|listed| sessions::instrumented_query(server.flavor, server.version, rows, listed)),
            );
            if gaps::can_ask_threads(server.flavor, server.version) {
                statements.push(gaps::waiting_threads_query(native::activity::ASKED_AGAIN));
            }
            statements.push(lock_capture::table_queues::sql(server.flavor, server.version));
            let list = RowLockList::of(server.flavor, server.version);
            statements.push(list.queues_sql(server.flavor, list.rounds()[0]));
            if list == RowLockList::InnoDb {
                statements.push(lock_capture::LATEST_INNODB_STATUS_SQL.into());
            }
            statements.extend([true, false].map(|applications| client_waits::query(server.flavor, applications)));
            if server_lists::may_be_refused(server.flavor, server.version) {
                statements.extend([lock_capture::LATEST_INNODB_STATUS_SQL.into(), unshown::running_statements_sql()]);
                statements.push(client_waits::STATES_SQL.into());
                statements.extend([true, false].map(client_waits::running_query));
            }
            Ok(statements)
        },
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        use native::activity::test_support::{in_transaction, polled, row, row_with};
        let runs =
            || row_with(1, "Query", true, &[("seconds", 12u64.into()), ("elapsed_ps", 12_000_000_000_000u64.into())]);
        let left_open = || in_transaction(row(2, "Sleep", false), 421, 300_000, None);
        crate::reads::Recording::of_both(|server| {
            server.gives(" AS lock_waiting_sessions", polled(vec![runs(), left_open()]))
        })
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "elapsed_ms": "12000", "state": "executing" })
    }
}

impl OwnRead for Poll {
    const SUBJECTS: &'static [RecipeSubject] = A_DATABASE;
    const SOURCES: &'static [&'static str] = &[sessions::SOURCE];
}

impl SharedRead for Poll {
    const COLLECTS: TelemetryCollection<DatasetFields<MysqlCaptureDataset>> = TelemetryCollection::Activity;
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
}

// The setup of the session, which server it is at both ends, the switches of the instruments, and the sessions. A second
// time for the sessions only where nobody knew that the server refuses its list of transactions. Once for the waiting
// threads only if the server counts more waits for rows than it lists, or if its last list was cut. Once for the tables only if
// somebody waits for one. Twice only if somebody waits for a row: for whom, and once more if there are more than ten queues.
// Once for who waits for a client only if a request has run for long, and a second time without the applications if the server
// refuses those. A schedule sends no more than this each minute, so a question without values costs half as much here.
//
// A server that refuses its own lists gets no more. It refuses the sessions once. InnoDB's status text has the times of the
// waits, and one question more says who waits for a client. In return, nobody asks for the waiting threads. Whose statement is
// the reason is only asked if a query is left over.
const MAX_BASELINE_QUERIES: u32 = SESSION_SETUP_QUERIES
    + metadata::IDENTITY_QUERIES
    + metadata::CLOSING_IDENTITY_QUERIES
    + 1
    + SESSIONS_QUERIES
    + TABLE_QUEUES_QUERIES
    + CLIENTS_QUERIES
    + 3 * QUERIES_WITH_VALUES;
/// Neither of these questions has values. The name of the database stands in their text.
const SESSIONS_QUERIES: u32 = 2;
const CLIENTS_QUERIES: u32 = 2;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.intersection(&CollectionBudget::ordinary_read());
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MOST_SESSIONS);
    budget.page_rows = budget.page_rows.min(MOST_SESSIONS);
    budget.max_queries = budget.max_queries.min(MAX_BASELINE_QUERIES);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(1_000);
    budget.total_timeout_ms = budget.total_timeout_ms.min(5_000);
    budget
}

pub async fn capture<R: QueryRead>(
    reader: &mut R,
    host: &impl CaptureHost,
    budget: &CollectionBudget,
    earlier: &mut EarlierPolls,
) -> Result<ActivityFrame<native::activity::MysqlActivityPoint>> {
    host.check_profile()?;
    let opening = reader.connection_generation();
    let before = metadata::activity(reader, host.target(), None).await?;
    let generation =
        reader.connection_generation().filter(|id| *id > 0).ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
    if opening.is_some_and(|old| old != generation) {
        return Err(CollectionStop::SourceChanged.error());
    }
    let mut held = SameConnection::new(reader, generation)?;
    let reader = &mut held;
    if let Some(profile) = host.profile() {
        profile.verify_metadata(&before)?;
        before.connection.require_performance_schema()?;
        // Without the right PROCESS the poll says in its coverage what it couldn't see. It still sees who waits.
        profile.bind_native(&before.activity_context(&before)?, reader.connection_generation())?;
    }
    let frame = native::activity::observe(reader, &before, budget, earlier).await?;
    let after = metadata::activity(reader, host.target(), Some(&before)).await?;
    let context = before.activity_context(&after)?;
    if let Some(profile) = host.profile() {
        profile.verify_final(&context, reader.connection_generation())?;
    }
    let started_at = before.started_second.and_then(native::local_context::started_at);
    let mut coverage = frame.coverage.with_server_start(started_at);
    let epoch = context.partition.native_epoch().ok_or_else(native::invalid)?.to_owned();
    if !context.partition.is_qualified() {
        coverage = coverage.partial_at_least(WhyPartial::UnknownServer);
        coverage.stopped.get_or_insert(CollectionStop::SourceUnavailable);
    }
    let snapshot = ActivitySnapshotDescription {
        database_writable: context.database_writable,
        epoch: Some(epoch),
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        at: frame.at,
        scope: MeasurementScope::Database,
        population: ActivityPopulation::DefaultDatabaseConnections,
        native_rows: frame.native_rows,
        counted: frame.counted,
        observations: frame.observations.len() as u32,
        coverage,
    };
    if !snapshot.is_valid() {
        return Err(CollectionStop::SourceChanged.error());
    }
    let mut polled = ActivityFrame { context, snapshot, rows: frame.observations };
    let sessions = polled.snapshot.native_rows;
    let answered = frame.open_questions.ask(reader, &before, earlier, &mut polled.rows, sessions).await;
    polled.snapshot.coverage.unread_blockers = answered.unread_blockers;
    polled.snapshot.coverage.unread_transactions = answered.unread_transactions;
    polled.snapshot.coverage.unread_client_waits = answered.clients.unread;
    if let Some(waiting) = &mut polled.snapshot.counted.waiting {
        // The server's own count doesn't have them.
        *waiting = waiting.saturating_add(answered.clients.waiting).min(sessions);
    }
    Ok(polled)
}
