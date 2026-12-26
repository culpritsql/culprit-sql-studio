use super::*;
use crate::instance::test_support::{epoch, metadata};
use crate::local_source::Context;
use crate::read::{Parameter, ReadError, ReadResult};
use crate::resources::test_support::{FakeRead, replace};
use crate::value::{Rec, Val};
use culprit_model::{ErrorCode, SharedResourceKind};
use culprit_mssql_knowledge::activity::reads::held::fixture::details;
use culprit_mssql_knowledge::activity::reads::held::page_targets::fixture::participant;
use culprit_mssql_knowledge::activity::reads::held::tempdb::fixture::task;
use culprit_mssql_knowledge::{request_work::task_space::TaskSpaceRead, session::SqlServerSession};
use culprit_protocol::{CollectionStop, LocalResourceReadScope};
use std::sync::{
    Mutex,
    atomic::{AtomicU32, Ordering},
};

type TaskSpaceReader<R> = Reader<R, TaskSpaceRequest>;

fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    bounded("mssql.task-space", requested)
}

pub(super) async fn script(read: &CaptureRead, server: Server) -> Captured {
    let session = server.answering(vec![
        (&["@targets.nodes("], vec![participant(0, &task(0))]),
        (&["sys.dm_exec_sql_text("], vec![details(0, "SELECT value FROM dbo.orders WHERE id=42")]),
        (&["sys.dm_db_task_space_usage"], vec![server.reports(&task(0)), server.reports(&task(1))]),
    ]);
    let sources = |frame: &TaskSpaceRead| vec![frame.coverage().unwrap().source];
    capture(read, TaskSpaceRequest(None), session, sources).await
}

fn default_budget() -> CollectionBudget {
    CollectionBudget { page_rows: 1, ..Default::default() }
}

fn with_io<R: NativeRead + 'static>(
    io: R,
    scope: Option<LocalResourceReadScope>,
    budget: &CollectionBudget,
    host: String,
    port: u16,
) -> TaskSpaceReader<R> {
    let options = ReadOptions { budget: bounded_budget(budget), identity: IdentityDetail::Endpoint };
    TaskSpaceReader::new(ActivityReader::new(io, options, host, port), TaskSpaceRequest(scope))
}

fn platform(edition: i64, major: i64) -> Rec {
    replace(&metadata(), &[("edition", Val::Int(edition)), ("major", Val::Int(major))])
}

fn authority(edition: i64, major: i64) -> Rec {
    let row = culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(edition);
    let mut fields = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.push(("task_space_permission", Val::Int(1)));
    replace(&Rec::of(&fields), &[("major", Val::Int(major))])
}

fn frame(edition: i64, major: i64) -> Vec<Rec> {
    [task(0), task(1)]
        .into_iter()
        .map(|row| replace(&row, &[("edition", Val::Int(edition)), ("major", Val::Int(major))]))
        .collect()
}

fn replies(edition: i64, major: i64) -> Vec<ReadResult<Vec<Rec>>> {
    let owner = || {
        if edition == 5 {
            vec![Ok(vec![authority(edition, major)])]
        } else {
            vec![Ok(vec![platform(edition, major)]), Ok(vec![epoch(100)]), Ok(vec![authority(edition, major)])]
        }
    };
    let check = participant(0, &task(0));
    let mut rows = vec![Ok(vec![platform(edition, major)])];
    if edition != 5 {
        rows.clear();
    }
    rows.extend(owner());
    rows.extend([
        Ok(frame(edition, major)),
        Ok(vec![check.clone()]),
        Ok(vec![details(0, "SELECT value FROM dbo.orders WHERE id=42")]),
        Ok(vec![check]),
    ]);
    rows.extend(owner());
    rows.extend(owner());
    rows
}

#[derive(Default)]
struct Trace {
    queries: Mutex<Vec<String>>,
    closed: AtomicU32,
}

struct SourceRead {
    inner: FakeRead,
    trace: Arc<Trace>,
    generation: Option<u64>,
    change_generation_at: Option<u32>,
}

#[async_trait::async_trait]
impl SqlServerSession for SourceRead {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::conn::standalone_owner()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<Parameter>, limit: usize) -> ReadResult<Vec<Rec>> {
        self.trace.queries.lock().unwrap().push(sql.into());
        self.inner.query(sql, parameters, limit).await
    }
    fn queries(&self) -> u32 {
        self.inner.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        self.generation
            .map(|generation| generation + u64::from(self.change_generation_at.is_some_and(|at| self.queries() >= at)))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.trace.closed.fetch_add(1, Ordering::SeqCst);
        self.inner.close().await
    }
}

impl NativeRead for SourceRead {}

fn source(
    io: FakeRead,
    scope: Option<LocalResourceReadScope>,
    budget: &CollectionBudget,
) -> (TaskSpaceReader<SourceRead>, Arc<Trace>) {
    source_with_generation(io, scope, budget, Some(1), None)
}

fn source_with_generation(
    io: FakeRead,
    scope: Option<LocalResourceReadScope>,
    budget: &CollectionBudget,
    generation: Option<u64>,
    change_at: Option<u32>,
) -> (TaskSpaceReader<SourceRead>, Arc<Trace>) {
    let trace = Arc::new(Trace::default());
    let reader = SourceRead { inner: io, trace: trace.clone(), generation, change_generation_at: change_at };
    (with_io(reader, scope, budget, "fixture.invalid".into(), 1433), trace)
}

async fn question_scope(writable: bool) -> LocalResourceReadScope {
    let role = if writable { "READ_WRITE" } else { "READ_ONLY" };
    let mut io = SourceRead {
        inner: FakeRead::new(vec![
            Ok(vec![platform(3, 16)]),
            Ok(vec![epoch(100)]),
            Ok(vec![replace(&authority(3, 16), &[("updateability", Val::Text(role.into()))])]),
        ]),
        trace: Arc::default(),
        generation: Some(1),
        change_generation_at: None,
    };
    let context = Context::read(&mut io, "fixture.invalid", 1433).await.unwrap();
    let execution = context.completed(&context).unwrap();
    LocalResourceReadScope::from_context(&execution).unwrap()
}

fn with_native_role(mut rows: Vec<ReadResult<Vec<Rec>>>, role: Option<&str>) -> Vec<ReadResult<Vec<Rec>>> {
    for rows in rows.iter_mut().flatten() {
        for row in rows {
            *row = replace(row, &[("updateability", role.map(|role| Val::Text(role.into())).unwrap_or(Val::Null))]);
        }
    }
    rows
}

#[tokio::test]
async fn boxed_reader_reuses_the_shared_native_owner_without_global_database_authority() {
    let (mut source, trace) = source(FakeRead::new(replies(3, 16)), None, &default_budget());
    let read = source.observe().await.unwrap();
    assert!(
        matches!(&read.context.partition, SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) } if member.kind == SharedResourceKind::Instance)
    );
    assert!(read.context.target.database().unwrap().incarnation.is_none());
    assert!(read.complete_scope);
    assert_eq!(source.query_count(), 10);
    assert_eq!(read.snapshot.observations.len(), 2);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), culprit_mssql_knowledge::scan::areas::task_space::MAX_BOXED_QUERIES);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
    assert!(trace.queries.lock().unwrap().iter().all(|sql| !sql.contains("sys.dm_user_db_resource_governance")));
    let queries = trace.queries.lock().unwrap();
    for index in [2, 9, 12] {
        assert!(queries[index].contains("sys.database_recovery_status"));
        assert!(queries[index].contains(" AS task_space_permission"));
        assert_eq!(
            queries[index].matches(culprit_mssql_knowledge::activity::reads::visibility::SERVER_STATE).count(),
            1
        );
    }
}

#[tokio::test]
async fn azure_reader_retains_native_identity_and_primary_admission_before_task_inventory() {
    for role in [Some("READ_WRITE"), Some("READ_ONLY"), None] {
        let mut rows = replies(5, 12);
        rows[1] = Ok(vec![replace(
            &authority(5, 12),
            &[("updateability", role.map(|role| Val::Text(role.into())).unwrap_or(Val::Null))],
        )]);
        let (mut source, trace) = source(FakeRead::new(rows), None, &default_budget());
        let read = source.observe().await;
        if role == Some("READ_WRITE") {
            let read = read.unwrap();
            assert_eq!(read.context.target.database().unwrap().incarnation.as_deref(), Some("logical-guid"));
            assert!(read.context.partition.is_qualified());
            assert_eq!(read.snapshot.observations.len(), 2);
            assert!(source.verify().await.unwrap());
            assert_eq!(source.query_count(), culprit_mssql_knowledge::scan::areas::task_space::MAX_AZURE_QUERIES);
            let queries = trace.queries.lock().unwrap();
            for index in [1, 6, 7] {
                assert!(queries[index].contains("sys.dm_user_db_resource_governance"));
                assert!(queries[index].contains(" AS task_space_permission"));
                assert!(!queries[index].contains("sys.database_recovery_status"));
            }
        } else {
            assert!(read.is_err());
            assert_eq!(source.query_count(), 2);
            assert!(trace.queries.lock().unwrap().iter().all(|sql| !sql.contains("FROM sys.dm_db_task_space_usage")));
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn unsupported_native_profiles_permissions_and_missing_socket_proof_refuse_before_task_inventory() {
    let budget = default_budget();
    for (edition, major) in [(3, 15), (8, 16), (6, 16)] {
        let (mut source, trace) = source(FakeRead::new(replies(edition, major)), None, &budget);
        assert_eq!(source.observe().await.err().unwrap().code, ErrorCode::Unsupported);
        assert!(trace.queries.lock().unwrap().iter().all(|sql| !sql.contains("FROM sys.dm_db_task_space_usage")));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let mut rows = replies(3, 16);
    rows[2] = Ok(vec![replace(&authority(3, 16), &[("task_space_permission", Val::Int(0))])]);
    let (mut denied, trace) = source(FakeRead::new(rows), None, &budget);
    assert_eq!(denied.observe().await.err().unwrap().code, ErrorCode::PermissionDenied);
    assert_eq!(denied.query_count(), 3);
    assert_eq!(denied.close().await, SourceShutdown::Quiescent);
    assert!(trace.queries.lock().unwrap().iter().all(|sql| !sql.contains("FROM sys.dm_db_task_space_usage")));
    for (field, value) in
        [("updateability", Val::Text("READ_ONLY".into())), ("database_guid", Val::Null), ("database_wide", Val::Int(0))]
    {
        let mut rows = replies(3, 16);
        rows[2] = Ok(vec![replace(&authority(3, 16), &[(field, value)])]);
        let (mut unavailable, trace) = source(FakeRead::new(rows), None, &budget);
        assert!(unavailable.observe().await.is_err(), "{field}");
        assert_eq!(unavailable.query_count(), 3);
        assert!(trace.queries.lock().unwrap().iter().all(|sql| !sql.contains("FROM sys.dm_db_task_space_usage")));
        assert_eq!(unavailable.close().await, SourceShutdown::Quiescent);
    }
    for generation in [None, Some(0)] {
        let (mut unknown, _) = source_with_generation(FakeRead::new(replies(3, 16)), None, &budget, generation, None);
        assert_eq!(
            CollectionStop::from_error(&unknown.observe().await.err().unwrap()),
            CollectionStop::SourceUnavailable
        );
        assert_eq!(unknown.query_count(), 3);
        assert_eq!(unknown.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn original_database_instance_role_clock_and_connection_changes_cannot_complete_capture() {
    let budget = default_budget();
    let mut rows = replies(5, 12);
    rows[2] = Ok(frame(5, 12)
        .iter()
        .map(|row| replace(row, &[("incarnation", Val::Text("foreign-logical-guid".into()))]))
        .collect());
    let (mut foreign_frame, trace) = source(FakeRead::new(rows), None, &budget);
    assert_eq!(
        CollectionStop::from_error(&foreign_frame.observe().await.err().unwrap()),
        CollectionStop::SourceChanged
    );
    assert_eq!(foreign_frame.query_count(), 3);
    assert_eq!(foreign_frame.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
    for (field, value) in [
        ("selected_database_id", Val::Int(8)),
        ("database_guid", Val::Text("replacement-database".into())),
        ("database_file_guid", Val::Text("replacement-file".into())),
        ("recovery_fork_guid", Val::Text("replacement-fork".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("observed_at", Val::Text("2020-01-01T05:59:59Z".into())),
    ] {
        let mut rows = replies(3, 16);
        rows[9] = Ok(vec![replace(&authority(3, 16), &[(field, value)])]);
        let (mut changed, _) = source(FakeRead::new(rows), None, &budget);
        assert!(changed.observe().await.is_err(), "{field}");
        assert_eq!(changed.query_count(), 10);
        assert_eq!(changed.close().await, SourceShutdown::Quiescent);
    }
    let mut rows = replies(3, 16);
    rows[8] = Ok(vec![epoch(101)]);
    let (mut changed, _) = source(FakeRead::new(rows), None, &budget);
    assert!(changed.observe().await.is_err());
    assert_eq!(changed.close().await, SourceShutdown::Quiescent);
    let mut rows = replies(3, 16);
    rows[9] =
        Ok(vec![replace(&authority(3, 16), &[("observed_at", Val::Text("2020-01-01T06:00:00.000000100Z".into()))])]);
    rows[12] =
        Ok(vec![replace(&authority(3, 16), &[("observed_at", Val::Text("2020-01-01T06:00:00.000000099Z".into()))])]);
    let (mut backwards, _) = source(FakeRead::new(rows), None, &budget);
    backwards.observe().await.unwrap();
    assert!(!backwards.verify().await.unwrap());
    assert_eq!(backwards.close().await, SourceShutdown::Quiescent);
    let (mut recycled, _) = source_with_generation(FakeRead::new(replies(3, 16)), None, &budget, Some(1), Some(13));
    recycled.observe().await.unwrap();
    assert!(recycled.verify().await.is_err());
    assert_eq!(recycled.query_count(), 13);
    assert_eq!(recycled.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn cancelled_failed_and_stricter_caller_reads_keep_the_original_close_owner_without_fallback() {
    let budget = default_budget();
    for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
        let mut io = FakeRead::new(replies(3, 16)).pause_on_query(4);
        io.shutdown = shutdown;
        let (mut source, trace) = source(io, None, &budget);
        assert!(tokio::time::timeout(std::time::Duration::from_millis(1), source.observe()).await.is_err());
        assert_eq!(source.query_count(), 4);
        assert_eq!(source.close().await, shutdown);
        assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
        assert!(source.verify().await.is_err());
        assert_eq!(source.query_count(), 4);
    }
    let mut limited_budget = default_budget();
    limited_budget.max_queries = 3;
    let (mut limited, trace) = source(FakeRead::new(replies(3, 16)).with_query_limit(3), None, &limited_budget);
    assert_eq!(CollectionStop::from_error(&limited.observe().await.err().unwrap()), CollectionStop::QueryLimit);
    assert_eq!(limited.query_count(), 3);
    assert_eq!(limited.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
    let mut capped_budget = default_budget();
    capped_budget.max_snapshot_rows = 1;
    let (mut capped, _) = source(FakeRead::new(replies(3, 16)), None, &capped_budget);
    let read = capped.observe().await.unwrap();
    assert_eq!(read.snapshot.observations.len(), 1);
    assert!(!read.complete_scope);
    assert!(capped.verify().await.unwrap());
    assert_eq!(capped.query_count(), culprit_mssql_knowledge::scan::areas::task_space::MAX_BOXED_QUERIES);
    assert_eq!(capped.close().await, SourceShutdown::Quiescent);
    for stop in [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
        let mut rows = replies(3, 16);
        rows[3] = Err(ReadError::Stopped(stop));
        let (mut failed, trace) = source(FakeRead::new(rows), None, &budget);
        assert_eq!(CollectionStop::from_error(&failed.observe().await.err().unwrap()), stop);
        assert_eq!(failed.query_count(), 4);
        assert_eq!(failed.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn bounded_budget_includes_session_setup_and_clamps_limits() {
    let bounded = bounded_budget(&default_budget());
    assert_eq!(
        (bounded.max_snapshot_rows, bounded.statement_timeout_ms, bounded.total_timeout_ms, bounded.max_queries),
        (200, 1000, 5000, 13 + ReadSession::SESSION_SETUP_QUERIES)
    );
}

#[tokio::test]
async fn source_question_reuses_native_task_reader_on_a_known_readable_member_without_changing_default_policy() {
    let budget = default_budget();
    for writable in [true, false] {
        let scope = question_scope(writable).await;
        let role = if writable { "READ_WRITE" } else { "READ_ONLY" };
        let (mut source, trace) =
            self::source(FakeRead::new(with_native_role(replies(3, 16), Some(role))), Some(scope), &budget);
        let read = source.observe().await.unwrap();
        assert_eq!(read.context.database_writable, Some(writable));
        assert_eq!(read.snapshot.observations.len(), 2);
        assert!(source.verify().await.unwrap());
        assert_eq!(source.query_count(), culprit_mssql_knowledge::scan::areas::task_space::MAX_BOXED_QUERIES);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
        assert_eq!(
            trace.queries.lock().unwrap().iter().filter(|sql| sql.contains("FROM sys.dm_db_task_space_usage")).count(),
            1
        );
    }
    let (mut ordinary, _) =
        self::source(FakeRead::new(with_native_role(replies(3, 16), Some("READ_ONLY"))), None, &budget);
    assert_eq!(ordinary.observe().await.err().unwrap().code, ErrorCode::Unsupported);
    assert_eq!(ordinary.query_count(), 3);
    assert_eq!(ordinary.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn source_question_rejects_a_before_after_role_sandwich_and_final_or_unknown_native_context() {
    let budget = default_budget();
    for defect in ["frame-role", "frame-unknown", "final-role", "unknown-initial"] {
        let scope = question_scope(false).await;
        let mut rows = with_native_role(replies(3, 16), Some("READ_ONLY"));
        let index = match defect {
            "frame-role" | "frame-unknown" => 3,
            "final-role" => 12,
            _ => 2,
        };
        if let Ok(native) = &mut rows[index] {
            for row in native {
                *row = replace(
                    row,
                    &[(
                        "updateability",
                        if defect.contains("unknown") { Val::Null } else { Val::Text("READ_WRITE".into()) },
                    )],
                );
            }
        }
        let (mut source, trace) = self::source(FakeRead::new(rows), Some(scope), &budget);
        if defect == "final-role" {
            source.observe().await.unwrap();
            assert!(!source.verify().await.unwrap());
        } else {
            assert!(source.observe().await.is_err());
            assert!(source.query_count() <= 4);
        }
        let before = source.query_count();
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert_eq!(source.query_count(), before);
        assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn source_question_owner_mismatch_caller_limits_and_cancellation_cannot_restore_or_replace_native_authority() {
    let budget = default_budget();
    let mut wrong = question_scope(true).await;
    let SourcePartition::InstanceLocal { epoch, .. } = &mut wrong.partition else { panic!() };
    *epoch = Some("foreign-native-process".into());
    let (mut source, trace) = self::source(FakeRead::new(replies(3, 16)), Some(wrong), &budget);
    assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 3);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(trace.queries.lock().unwrap().iter().all(|sql| !sql.contains("FROM sys.dm_db_task_space_usage")));
    let mut limited_budget = default_budget();
    limited_budget.max_queries = 3;
    let (mut limited, trace) = self::source(
        FakeRead::new(replies(3, 16)).with_query_limit(3),
        Some(question_scope(true).await),
        &limited_budget,
    );
    assert_eq!(CollectionStop::from_error(&limited.observe().await.err().unwrap()), CollectionStop::QueryLimit);
    assert_eq!(limited.query_count(), 3);
    assert_eq!(limited.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
    for stop in [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
        let scope = question_scope(true).await;
        let mut rows = replies(3, 16);
        rows[3] = Err(ReadError::Stopped(stop));
        let (mut source, trace) = self::source(FakeRead::new(rows), Some(scope), &budget);
        assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), stop);
        let calls = source.query_count();
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        assert!(source.verify().await.is_err());
        assert_eq!(source.query_count(), calls);
        assert_eq!(trace.closed.load(Ordering::SeqCst), 1);
    }
}
