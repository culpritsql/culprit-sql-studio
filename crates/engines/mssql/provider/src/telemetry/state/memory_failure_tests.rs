use super::*;
use crate::telemetry::frozen::{
    self,
    tests::{Scripted, scripted},
};
use crate::{
    resources::{
        pool::test_support::identity_row,
        test_support::{FakeRead, replace},
    },
    value::{Rec, Val},
};
use culprit_mssql_knowledge::{
    memory_failures::reads::fixture::{platform, row},
    resources::{
        counter_capture::{
            CounterRead::{self, MemoryFailures},
            CounterRows,
        },
        reads::history::pool::fixture::process_start,
    },
};

const RECIPE: &str = "mssql.memory-failures";

pub(in crate::telemetry) fn subject() -> CollectionSubject {
    CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: culprit_mssql_knowledge::ID,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("fixture-server").qualified("kind", "azure-sql-logical-server"),
            native: NativeIdentity::new("fixture-pool"),
        },
    }
}
fn budget() -> CollectionBudget {
    CollectionBudget { page_rows: 1, ..Default::default() }
}
fn source(after: Rec, failure: Option<ReadError>) -> Scripted<CounterRead> {
    source_with_budget(after, failure, &subject(), &budget())
}
fn source_with_budget(
    after: Rec,
    failure: Option<ReadError>,
    subject: &CollectionSubject,
    budget: &CollectionBudget,
) -> Scripted<CounterRead> {
    let io = FakeRead::new(replies(after, failure));
    scripted(RECIPE, io, MemoryFailures, subject, budget, None).unwrap()
}
pub(in crate::telemetry) fn pool_replies() -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    replies(identity_row(), None)
}
pub(in crate::telemetry) fn instance_replies() -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    use crate::instance::test_support::{epoch, metadata};
    let managed = |at: &str| replace(&metadata(), &[("edition", Val::Int(8)), ("observed_at", Val::Text(at.into()))]);
    vec![
        Ok(vec![managed("2020-01-01T06:02:00Z")]),
        Ok(vec![epoch(100)]),
        Ok(vec![super::tests::clock(false, "2020-01-01T06:02:00Z")]),
        Ok(vec![platform(8)]),
        Ok(vec![row()]),
        Ok(vec![super::tests::clock(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![managed("2020-01-01T06:02:02Z")]),
        Ok(vec![epoch(100)]),
    ]
}
fn replies(after: Rec, failure: Option<ReadError>) -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    let mut replies = vec![
        Ok(vec![platform(5)]),
        Ok(vec![identity_row()]),
        Ok(vec![process_start(true)]),
        Ok(vec![super::tests::clock(false, "2020-01-01T06:02:00Z")]),
        Ok(vec![crate::resources::pool::test_support::pressure("2020-01-01T06:02:00Z")]),
        failure.map_or_else(|| Ok(vec![row(), row()]), Err),
    ];
    replies.extend([Ok(vec![super::tests::clock(false, "2020-01-01T06:02:01Z")]), Ok(vec![after])]);
    replies
}

#[tokio::test]
async fn nine_total_queries_keep_setup_and_both_clocks_without_widening_a_stricter_caller() {
    let limits = crate::capture_budgets::bounded(RECIPE, &budget());
    assert_eq!(limits.max_queries, 9);
    assert_eq!(limits.max_snapshot_rows, 128);
    assert_eq!(limits.statement_timeout_ms, 3000);
    assert_eq!(limits.total_timeout_ms, 10_000);
    for limit in [9, 8] {
        let mut requested = budget();
        requested.max_queries = limit;
        let mut source = source_with_budget(identity_row(), None, &subject(), &requested);
        source.observe().await.unwrap();
        assert!(source.trace.calls.lock().unwrap()[4].sql.contains("sys.dm_elastic_pool_resource_stats"));
        if limit == 9 {
            assert!(source.verify().await.unwrap());
        } else {
            assert_eq!(CollectionStop::from_error(&source.verify().await.unwrap_err()), CollectionStop::QueryLimit);
        }
        assert_eq!(source.query_count(), limit - 1, "the reader cannot spend its reserved session setup slot");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn constructing_shared_oom_and_pool_operational_profiles_is_read_free_with_independent_caps() {
    let pool =
        Arc::new(crate::conn::Pool::new(crate::test_support::config(1, "never-opened", "unused", "culprit"), None));
    let mut source = frozen::open(
        pool,
        crate::telemetry::held::tests::row(RECIPE),
        MemoryFailures,
        culprit_mssql_knowledge::query_store::reads::history::fixture::opening(subject(), budget()),
        None,
    )
    .unwrap();
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let subject = subject();
    let caller = budget();
    assert!(culprit_mssql_knowledge::operations::reads::current::pool::is_pool(&subject));
    let limits = native_budget(&subject, &caller);
    assert_eq!(limits.max_queries, 22, "shared tempdb retains its own admission and native point");
    assert_eq!(limits.max_snapshot_rows, caller.max_snapshot_rows);
    assert_eq!(limits.page_bytes, 512 * 1024);
    assert_eq!(limits.total_bytes, 8 * 1024 * 1024);
    assert_eq!(limits.statement_timeout_ms, 1000);
    assert_eq!(limits.total_timeout_ms, 15000);
    assert_eq!(crate::capture_budgets::bounded(RECIPE, &caller).max_queries, 9, "the OOM ledger remains independent");
    let mut source = operational(FakeRead::new(vec![]), &subject, &caller).unwrap();
    assert!(source.trace.calls().is_empty(), "constructing a pool profile never acquires its native owner");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let stricter = CollectionBudget {
        max_queries: 7,
        max_snapshot_rows: 4,
        page_rows: 1,
        page_bytes: 1024,
        total_bytes: 2048,
        max_pages: 3,
        max_sql_bytes: 1024,
        max_plan_bytes: 1024,
        statement_timeout_ms: 20,
        total_timeout_ms: 40,
    };
    stricter.validate().unwrap();
    let bounded = native_budget(&subject, &stricter);
    assert_eq!(bounded, stricter, "every stricter caller dimension stays selected");
}

#[tokio::test]
async fn explicit_pool_capture_pages_a_frozen_native_multiset_and_rechecks_the_exact_owner() {
    let mut source = source(identity_row(), None);
    let frame = source.observe().await.unwrap();
    assert!(
        matches!(frame.context.target, CollectionTarget::Shared(ref target) if target.kind == SharedResourceKind::Pool)
    );
    assert!(frame.context.has_qualified_local_owner(), "the rows belong to one start of the pool's process");
    assert_eq!(frame.coverage.records, 2);
    assert_eq!(frame.coverage.state, SourceState::Collected);
    let Some(CounterRows::MemoryFailures(rows)) = frame.rows else { panic!("memory failure rows") };
    assert_eq!(rows.len(), 2);
    let positions = rows.iter().map(|fact| fact.position).collect::<Vec<_>>();
    let keys = rows.iter().map(|fact| fact.key().unwrap()).collect::<Vec<_>>();
    assert_eq!(positions, [0, 1]);
    assert_ne!(keys[0], keys[1]);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 8);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_changed_member_role_or_pool_cannot_publish_the_buffer_as_verified() {
    for after in [
        replace(&identity_row(), &[("pool_name", Val::Text("changed-pool".into()))]),
        replace(&identity_row(), &[("physical_incarnation", Val::Text("changed-process".into()))]),
    ] {
        let mut source = source(after, None);
        source.observe().await.unwrap();
        assert!(!source.verify().await.unwrap());
        let _ = source.close().await;
    }
}

#[tokio::test]
async fn terminal_native_reads_stop_before_final_clock_and_identity_sql() {
    for stop in [CollectionStop::TimedOut, CollectionStop::CancellationUnconfirmed, CollectionStop::ByteLimit] {
        let mut source = source(identity_row(), Some(ReadError::Stopped(stop)));
        assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), stop);
        assert_eq!(source.query_count(), 6);
        assert!(source.verify().await.is_err());
        let _ = source.close().await;
    }
}

#[test]
fn memory_failure_subject_refusals_and_the_independent_pool_operational_route_stay_explicit() {
    for fault in ["database", "node", "foreign-engine"] {
        let mut invalid = subject();
        match fault {
            "database" => invalid = CollectionSubject::Database,
            "node" => {
                let CollectionSubject::Shared { resource } = &mut invalid else { panic!() };
                resource.kind = SharedResourceKind::Node;
            }
            "foreign-engine" => {
                let CollectionSubject::Shared { resource } = &mut invalid else { panic!() };
                resource.engine = EngineId::from_static("postgres");
            }
            _ => unreachable!(),
        }
        assert!(scripted(RECIPE, FakeRead::new(vec![]), MemoryFailures, &invalid, &budget(), None).is_err(), "{fault}");
    }
    let subject = subject();
    assert!(culprit_mssql_knowledge::operations::reads::current::pool::is_pool(&subject));
    let source = operational(FakeRead::new(vec![]), &subject, &budget()).unwrap();
    assert_eq!(native_budget(&subject, &budget()).max_queries, 22);
    assert!(source.trace.calls().is_empty());
}
