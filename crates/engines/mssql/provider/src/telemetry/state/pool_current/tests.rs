use super::super::*;
use crate::read::{Parameter, ReadResult};
use crate::resources::test_support::refusal;
use crate::resources::test_support::{FakeRead, replace};
use crate::telemetry::frozen::tests::{Scripted, scripted};
use crate::telemetry::state::tests::clock;
use crate::value::{Rec, Val};
use culprit_mssql_knowledge::resources::counter_capture::{
    CounterRead::{self, Waits},
    CounterRows, wait_budget as bounded_budget,
};
use culprit_mssql_knowledge::resources::reads::history::pool::fixture::settings_member;
use std::sync::atomic::Ordering;

const BEFORE: &str = "2020-01-01T06:00:00Z";
const FROM: &str = "2020-01-01T06:00:01Z";
const UNTIL: &str = "2020-01-01T06:00:02Z";
const FINAL: &str = "2020-01-01T06:00:03Z";

fn member(at: &str) -> Rec {
    let row = settings_member(at);
    let extra = [
        ("selected_database_id", Val::Int(7)),
        ("database_id", Val::Int(7)),
        ("pool_engine_edition", Val::Int(5)),
        ("native_tier", Val::Text("General Purpose".into())),
        ("server_performance_state", Val::Int(1)),
        ("metadata_visibility", Val::Int(1)),
    ];
    Rec::of(
        &row.columns()
            .chain(extra.iter().map(|(name, value)| (*name, value)))
            .map(|(name, value)| (name, value.clone()))
            .collect::<Vec<_>>(),
    )
}
pub(in crate::telemetry) fn wait() -> Rec {
    Rec::of(&[
        ("wait_type", Val::Text("WRITELOG".into())),
        ("waiting_tasks_count", Val::Int(2)),
        ("wait_time_ms", Val::Int(5)),
        ("signal_wait_time_ms", Val::Int(1)),
        ("max_wait_time_ms", Val::Int(3)),
    ])
}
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
fn budget(total: u32) -> CollectionBudget {
    CollectionBudget { max_queries: total, ..Default::default() }
}
pub(in crate::telemetry) fn replies() -> Vec<ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![member(BEFORE)]),
        Ok(vec![clock(true, FROM)]),
        Ok(vec![crate::resources::pool::test_support::pressure(FROM)]),
        Ok(vec![wait()]),
        Ok(vec![member(UNTIL)]),
        Ok(vec![member(FINAL)]),
    ]
}
fn capture(
    io: FakeRead,
    subject: &CollectionSubject,
    caller: &CollectionBudget,
    approval: Option<crate::ActivityApproval>,
) -> Result<Scripted<CounterRead>> {
    scripted("mssql.pool-wait-counters", io, Waits, subject, caller, approval)
}
fn source(rows: Vec<ReadResult<Vec<Rec>>>, total: u32) -> Scripted<CounterRead> {
    capture(FakeRead::new(rows).with_generation(1), &subject(), &budget(total), None).unwrap()
}
#[tokio::test]
async fn original_pool_waits_reuse_native_membership_and_state_owner_in_seven_reads_plus_one_set() {
    let mut source = source(replies(), 8);
    let frame = source.observe().await.unwrap();
    let authority = frame.pool.as_ref().unwrap();
    assert_eq!(authority.before.database_id, 7);
    assert_eq!(authority.before.observed_at, "2020-01-01T06:00:00.000000000Z");
    assert_eq!(frame.context.observed_from, "2020-01-01T06:00:01.000000000Z");
    assert_eq!(frame.context.observed_until, "2020-01-01T06:00:02.000000000Z");
    assert_eq!(frame.context.database_writable, None);
    assert!(authority.before.database_writable);
    assert!(authority.after.database_writable);
    let Some(CounterRows::Waits(rows)) = frame.rows else { panic!() };
    assert_eq!(rows[0].scope, MeasurementScope::Pool);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 7);
    for index in [1, 5, 6] {
        let calls = source.trace.calls.lock().unwrap();
        let membership = &calls[index];
        assert!(membership.sql.contains("SELECT TOP (1) CAST(1 AS int) FROM sys.fn_my_permissions(NULL,N'SERVER')"));
        assert!(membership.sql.contains("granted_permission.permission_name=N'VIEW SERVER PERFORMANCE STATE'"));
        assert!(!membership.sql.contains("HAS_PERMS_BY_NAME(NULL,NULL"));
        assert!(!membership.sql.contains("VIEW DATABASE STATE") && !membership.sql.contains("IS_SRVROLEMEMBER"));
        assert_eq!(membership.limit, 2);
        assert!(membership.parameters.is_empty());
    }
    {
        let calls = source.trace.calls.lock().unwrap();
        assert!(calls[3].sql.contains("sys.dm_elastic_pool_resource_stats"));
        let call = &calls[4];
        assert!(
            call.sql.contains("TOP (@P1)")
                && call.sql.contains("sys.dm_os_wait_stats")
                && call.sql.contains("ORDER BY wait_type")
        );
        assert_eq!(call.limit, 501);
        assert!(matches!(call.parameters[0], Parameter::Integer(501)));
    }
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn total_seven_cannot_spend_the_set_reservation_or_omit_final_membership() {
    let mut source = source(replies(), 7);
    source.observe().await.unwrap();
    assert_eq!(CollectionStop::from_error(&source.verify().await.err().unwrap()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    let caller = CollectionBudget {
        max_queries: 99,
        max_snapshot_rows: 3,
        page_rows: 2,
        page_bytes: 1024,
        total_bytes: 2048,
        statement_timeout_ms: 250,
        total_timeout_ms: 1000,
        ..Default::default()
    };
    let actual = bounded_budget(&caller);
    assert_eq!(actual.max_queries, 8);
    assert_eq!(actual.max_snapshot_rows, 3);
    assert_eq!(actual.page_rows, 2);
    assert_eq!(actual.page_bytes, 1024);
    assert_eq!(actual.total_bytes, 2048);
    assert_eq!(actual.statement_timeout_ms, 250);
    assert_eq!(actual.total_timeout_ms, 1000);
}
#[tokio::test]
async fn hyperscale_unknown_tier_or_permission_never_reads_or_publishes_pool_waits_or_healthy_empty() {
    for (name, value) in [
        ("native_tier", Val::Text("Hyperscale".into())),
        ("native_tier", Val::Null),
        ("server_performance_state", Val::Null),
        ("server_performance_state", Val::Int(0)),
    ] {
        let mut rows = replies();
        rows.remove(4).expect("the positive fixture contains the wait response");
        rows.remove(3).expect("the positive fixture contains the admission response");
        for index in [1, 3, 4] {
            let data = rows[index].as_mut().unwrap();
            data[0] = replace(&data[0], &[(name, value.clone())]);
        }
        let mut source = source(rows, 8);
        let frame = source.observe().await.unwrap();
        assert_eq!(frame.coverage.state, SourceState::Unavailable);
        assert!(!frame.coverage.complete_scope);
        assert_eq!(frame.coverage.records, 0);
        assert!(frame.rows.is_none());
        assert!(source.verify().await.unwrap());
        assert_eq!(source.query_count(), 5);
        assert!(!source.trace.calls.lock().unwrap().iter().any(|call| call.sql.contains("sys.dm_os_wait_stats")));
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn changed_native_membership_role_visibility_and_backward_final_clock_refuse_the_original() {
    for (name, value) in [
        ("pool_name", Val::Text("foreign".into())),
        ("incarnation", Val::Text("33333333-3333-3333-3333-333333333333".into())),
        ("physical_incarnation", Val::Text("44444444-4444-4444-4444-444444444444".into())),
        ("selected_database_id", Val::Int(8)),
        ("native_tier", Val::Text("Hyperscale".into())),
        ("server_performance_state", Val::Null),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("observed_at", Val::Text(FROM.into())),
    ] {
        let mut rows = replies();
        rows[6] = Ok(vec![replace(&member(FINAL), &[(name, value)])]);
        let mut source = source(rows, 8);
        source.observe().await.unwrap();
        assert!(!matches!(source.verify().await, Ok(true)), "{name}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    for at in [UNTIL, FINAL] {
        let mut rows = replies();
        rows[6] = Ok(vec![member(at)]);
        let mut source = source(rows, 8);
        source.observe().await.unwrap();
        assert!(source.verify().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let mut source = source(replies(), 8);
    source.observe().await.unwrap();
    source.trace.retired.store(true, Ordering::SeqCst);
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn changed_closing_membership_prevents_publication_and_permission_failure_is_distinct_from_empty() {
    let mut rows = replies();
    rows[5] = Ok(vec![replace(&member(UNTIL), &[("pool_name", Val::Text("foreign".into()))])]);
    let mut stopped = source(rows, 8);
    assert!(stopped.observe().await.is_err());
    assert_eq!(stopped.close().await, SourceShutdown::Quiescent);
    for denied in [false, true] {
        let mut rows = replies();
        rows[4] = if denied { Err(refusal(ErrorCode::PermissionDenied, 300)) } else { Ok(vec![]) };
        let mut source = source(rows, 8);
        let frame = source.observe().await.unwrap();
        assert_eq!(frame.coverage.state, if denied { SourceState::Unavailable } else { SourceState::Empty });
        if denied {
            assert!(frame.rows.is_none());
        } else {
            let Some(CounterRows::Waits(rows)) = frame.rows else { panic!() };
            assert!(rows.is_empty());
        }
        assert!(source.verify().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn cancellation_debt_never_triggers_membership_followup_or_verified_finish() {
    let mut rows = replies();
    rows[4] = Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
    let mut io = FakeRead::new(rows).with_generation(1);
    io.shutdown = SourceShutdown::Unconfirmed;
    let mut source = capture(io, &subject(), &budget(8), None).unwrap();
    assert_eq!(
        CollectionStop::from_error(&source.observe().await.err().unwrap()),
        CollectionStop::CancellationUnconfirmed
    );
    assert_eq!(source.query_count(), 5);
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), 5);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
}

#[tokio::test]
async fn foreign_requested_pool_unknown_native_member_and_secondary_stop_before_data_or_admission() {
    for (name, value) in [
        ("pool_name", Val::Text("foreign-pool".into())),
        ("server_name", Val::Text("foreign-server".into())),
        ("pool_name", Val::Null),
        ("incarnation", Val::Text("00000000-0000-0000-0000-000000000000".into())),
        ("database_id", Val::Int(0)),
        ("updateability", Val::Text("READ_ONLY".into())),
    ] {
        let mut rows = replies();
        rows[1] = Ok(vec![replace(&member(BEFORE), &[(name, value)])]);
        let mut source = source(rows, 8);
        assert!(source.observe().await.is_err(), "{name}");
        assert_eq!(source.query_count(), 2);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let mut rows = replies();
    rows[0] = Ok(vec![Rec::of(&[("edition", Val::Int(3))])]);
    let mut source = source(rows, 8);
    assert!(source.observe().await.is_err());
    assert_eq!(source.query_count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn failed_effective_server_permission_witness_never_falls_back_to_database_visibility() {
    for (error, shutdown) in [
        (refusal(ErrorCode::PermissionDenied, 300), SourceShutdown::Quiescent),
        (refusal(ErrorCode::QueryFailed, 208), SourceShutdown::Quiescent),
        (ReadError::Stopped(CollectionStop::TimedOut), SourceShutdown::Quiescent),
        (ReadError::Stopped(CollectionStop::CancellationUnconfirmed), SourceShutdown::Unconfirmed),
    ] {
        let expected = match &error {
            ReadError::Source(error) => error.code,
            ReadError::Stopped(stop) => stop.error().code,
        };
        let mut rows = replies();
        rows[1] = Err(error);
        let mut io = FakeRead::new(rows).with_generation(1);
        io.shutdown = shutdown;
        let mut source = capture(io, &subject(), &budget(8), None).unwrap();
        assert_eq!(source.observe().await.err().unwrap().code, expected);
        assert_eq!(source.query_count(), 2);
        assert!(source.verify().await.is_err());
        assert_eq!(source.query_count(), 2, "failed authority cannot start a final-membership query");
        assert!(!source.trace.calls.lock().unwrap().iter().any(|call| call.sql.contains("sys.dm_os_wait_stats")));
        assert_eq!(source.close().await, shutdown);
    }
}
