use super::*;
use crate::resources::test_support::refusal;
use crate::telemetry::frozen::tests::{Scripted, scripted};
use crate::{
    instance::test_support::{epoch, metadata},
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_mssql_knowledge::resources::{
    native_fields::MssqlNativeField,
    numa_nodes::{MssqlNumaNodeKind, NumaNodeRead},
    processor_capture::{
        ProcessorPopulation,
        ProcessorRead::{self, NumaNodes},
    },
};
use std::sync::atomic::Ordering;

fn budget(total: u32) -> CollectionBudget {
    CollectionBudget { max_queries: total, ..super::shared_tests::budget() }
}
fn capture(io: FakeRead, subject: &CollectionSubject, caller: &CollectionBudget) -> Result<Scripted<ProcessorRead>> {
    scripted("mssql.numa-nodes", io, NumaNodes, subject, caller, None)
}
fn source(total: u32, deny_cpu: bool, changed: bool) -> Scripted<ProcessorRead> {
    let io = replies(deny_cpu, changed, "2020-01-01T06:02:01Z").with_generation(1);
    capture(io, &super::shared_tests::subject(), &budget(total)).unwrap()
}
/// A server that shows every column, or only those that each supported version has.
pub(in crate::telemetry) fn layout_replies(every_column: bool) -> Vec<crate::read::ReadResult<Vec<crate::value::Rec>>> {
    let mut replies = node_replies(false, false, "2020-01-01T06:02:01Z");
    if !every_column {
        for (index, kind) in [(3, MssqlNumaNodeKind::Cpu), (5, MssqlNumaNodeKind::Memory)] {
            let (required, missing): (Vec<_>, Vec<_>) = kind.fields().iter().partition(|field| field.required_column);
            let named = |field: &&MssqlNativeField| crate::value::Rec::of(&[("name", Val::Text(field.name.into()))]);
            replies[index] = Ok(required.iter().map(named).collect());
            let Ok(rows) = &replies[index + 1] else { panic!("a row of nodes") };
            let missing: Vec<_> = missing.iter().map(|field| (field.name, Val::Null)).collect();
            replies[index + 1] = Ok(vec![replace(&rows[0], &missing)]);
        }
    }
    replies
}
fn replies(deny_cpu: bool, changed: bool, final_at: &str) -> FakeRead {
    FakeRead::new(node_replies(deny_cpu, changed, final_at))
}
fn node_replies(deny_cpu: bool, changed: bool, final_at: &str) -> Vec<crate::read::ReadResult<Vec<crate::value::Rec>>> {
    let cpu = MssqlNumaNodeKind::Cpu;
    let memory = MssqlNumaNodeKind::Memory;
    let mut replies =
        vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![super::tests::clock(false, "2020-01-01T06:02:00Z")])];
    if deny_cpu {
        replies.push(Err(refusal(ErrorCode::PermissionDenied, 300)))
    } else {
        replies.extend([
            Ok(culprit_mssql_knowledge::resources::reads::numa_nodes::fixture::layout(cpu)),
            Ok(vec![culprit_mssql_knowledge::resources::reads::numa_nodes::fixture::row(cpu)]),
        ]);
    }
    replies.extend([
        Ok(culprit_mssql_knowledge::resources::reads::numa_nodes::fixture::layout(memory)),
        Ok(vec![culprit_mssql_knowledge::resources::reads::numa_nodes::fixture::row(memory)]),
        Ok(vec![super::tests::clock(false, "2020-01-01T06:02:01Z")]),
        Ok(vec![replace(
            &metadata(),
            &[("process_id", Val::Int(if changed { 43 } else { 42 })), ("observed_at", Val::Text(final_at.into()))],
        )]),
        Ok(vec![epoch(100)]),
    ]);
    replies
}
#[tokio::test]
async fn explicit_node_profile_pays_ten_native_reads_plus_setup_and_preserves_two_original_populations() {
    let mut source = capture(
        replies(false, false, "2020-01-01T06:02:01Z").with_generation(1),
        &super::shared_tests::subject(),
        &budget(11),
    )
    .unwrap();
    let frame = source.observe().await.unwrap();
    assert!(frame.context.is_valid());
    assert_eq!(frame.sources.len(), 2);
    assert_eq!(frame.populations.iter().map(ProcessorPopulation::record_count).sum::<usize>(), 2);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count() + ReadSession::SESSION_SETUP_QUERIES, 11);
    assert!(source.trace.calls.lock().unwrap().iter().all(|call| call.sql.contains("/* culprit */")));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn one_denied_family_preserves_the_other_and_tighter_total_withholds_final_verification() {
    let mut denied = source(11, true, false);
    let frame = denied.observe().await.unwrap();
    assert_eq!(frame.populations.iter().map(ProcessorPopulation::record_count).sum::<usize>(), 1);
    assert_eq!(frame.sources[0].state, SourceState::Unavailable);
    assert_eq!(frame.sources[1].state, SourceState::Collected);
    assert!(denied.verify().await.unwrap());
    assert_eq!(denied.close().await, SourceShutdown::Quiescent);
    let mut tight = source(10, false, false);
    tight.observe().await.unwrap();
    assert_eq!(CollectionStop::from_error(&tight.verify().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(tight.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn process_or_socket_reuse_cannot_verify_and_unknown_socket_stops_before_node_work() {
    let mut process = source(11, false, true);
    process.observe().await.unwrap();
    assert!(!process.verify().await.unwrap());
    assert_eq!(process.close().await, SourceShutdown::Quiescent);
    let mut socket = capture(
        replies(false, false, "2020-01-01T06:02:01Z").with_generation(1).change_generation_at(9),
        &super::shared_tests::subject(),
        &budget(11),
    )
    .unwrap();
    socket.observe().await.unwrap();
    assert!(!socket.verify().await.unwrap());
    assert_eq!(socket.close().await, SourceShutdown::Quiescent);
    let mut unknown = capture(
        replies(false, false, "2020-01-01T06:02:01Z").without_generation(),
        &super::shared_tests::subject(),
        &budget(11),
    )
    .unwrap();
    assert_eq!(CollectionStop::from_error(&unknown.observe().await.err().unwrap()), CollectionStop::SourceUnavailable);
    assert_eq!(unknown.query_count(), 2);
    assert_eq!(unknown.close().await, SourceShutdown::Quiescent);
}
#[test]
fn node_recipe_does_not_accept_database_or_pool_and_intersects_every_caller_limit() {
    for subject in [
        CollectionSubject::Database,
        CollectionSubject::Shared {
            resource: SharedResourceIdentity {
                engine: culprit_mssql_knowledge::ID,
                kind: SharedResourceKind::Pool,
                namespace: NativeIdentity::new("pool-space"),
                native: NativeIdentity::new("pool"),
            },
        },
    ] {
        assert!(capture(FakeRead::new(vec![]), &subject, &budget(11)).is_err());
    }
    let caller = CollectionBudget {
        max_queries: 7,
        page_rows: 2,
        page_bytes: 4096,
        total_bytes: 8192,
        max_snapshot_rows: 3,
        statement_timeout_ms: 500,
        total_timeout_ms: 2000,
        ..Default::default()
    };
    assert_eq!(NumaNodes.budget(&caller), caller);
    assert_eq!(NumaNodes.budget(&CollectionBudget::upper_limits()).max_queries, 11);
}

#[tokio::test]
async fn final_native_clock_must_not_precede_the_last_population_boundary() {
    for (at, expected) in
        [("2020-01-01T06:02:01Z", true), ("2020-01-01T06:02:02Z", true), ("2020-01-01T06:02:00.9999999Z", false)]
    {
        let mut source =
            capture(replies(false, false, at).with_generation(1), &super::shared_tests::subject(), &budget(11))
                .unwrap();
        source.observe().await.unwrap();
        assert_eq!(source.verify().await.unwrap(), expected, "{at}");
        assert_eq!(source.query_count(), 10);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn cancelled_node_metadata_read_stops_before_the_other_population_and_still_retires_its_original_reader() {
    let mut io = FakeRead::new(vec![
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![super::tests::clock(false, "2020-01-01T06:02:00Z")]),
        Err(crate::read::ReadError::Stopped(CollectionStop::Cancelled)),
    ]);
    io.shutdown = SourceShutdown::Unconfirmed;
    let mut source = capture(io.with_generation(1), &super::shared_tests::subject(), &budget(11)).unwrap();
    let error = source.observe().await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::Cancelled);
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(source.trace.closed.load(Ordering::SeqCst), 1);
}
