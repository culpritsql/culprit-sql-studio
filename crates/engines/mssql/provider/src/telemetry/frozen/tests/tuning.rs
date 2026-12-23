use super::{Replies, Scripted, scripted};
use crate::capture_budgets::bounded;
use crate::instance::test_support::{epoch, metadata};
use crate::query_store::tuning::{Kind, Layout};
use crate::read::ReadError;
use crate::resources::test_support::refusal;
use crate::resources::test_support::{FakeRead, replace};
use crate::telemetry::state::tests::{clock, pressure};
use crate::value::{Rec, Val};
use culprit_model::Counter;
use culprit_model::{ErrorCode, ResetMarker, SharedResourceKind, SourceState};
use culprit_mssql_knowledge::query_store::reads::tuning::native::fixture::{
    forced_row, layout_row, option_row, recommendation_row,
};
use culprit_mssql_knowledge::resources::reads::history::fixture::instance_pressure_row;
use culprit_mssql_knowledge::{
    query_store::snapshot::{QueryPlanPoint, QueryPlanRows},
    read_sources,
    workload_advice::{QueryStoreScope, capture::TuningRow},
};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject, SourcePartition, SourceShutdown};

const RECIPE: &str = "mssql.tuning";

fn authority(at: &str) -> Rec {
    replace(
        &culprit_mssql_knowledge::activity::reads::held::database_context::fixture::row(3),
        &[("observed_at", Val::Text(at.into()))],
    )
}
pub(super) fn replies() -> Replies {
    let layout = replace(&layout_row(), &[("runtime_replica", Val::Int(0))]);
    let forced =
        replace(&forced_row(), &[("force_failure_count", Val::Int(0)), ("last_force_failure_reason_desc", Val::Null)]);
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(3))])]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z")]),
        Ok(vec![clock(true, "2020-01-01T06:00:00Z")]),
        Ok(vec![instance_pressure_row()]),
        Ok(vec![layout]),
        Ok(vec![instance_pressure_row()]),
        Ok(vec![option_row()]),
        Ok(vec![instance_pressure_row()]),
        Ok(vec![]),
        Ok(vec![instance_pressure_row()]),
        Ok(vec![forced]),
        Ok(vec![instance_pressure_row()]),
        Ok(vec![]),
        Ok(vec![clock(true, "2020-01-01T06:00:01Z")]),
        Ok(vec![metadata()]),
        Ok(vec![epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:02Z")]),
    ]
}
/// A server whose Query Store names the replicas of its hints and their sources, or neither.
pub(super) fn layouts() -> impl Iterator<Item = Rec> {
    [(0, 0), (0, 1), (1, 0), (1, 1)].into_iter().map(|(replica, source)| {
        let columns = [
            ("runtime_replica", Val::Int(0)),
            ("forcing_type", Val::Int(replica)),
            ("hint_replica", Val::Int(replica)),
            ("hint_source", Val::Int(source)),
        ];
        replace(&layout_row(), &columns)
    })
}
pub(super) fn azure_replies() -> Replies {
    let identity = crate::query_store::window_sql::tests::azure_row();
    let layout = replace(&layout_row(), &[("runtime_replica", Val::Int(0))]);
    let pressure = pressure(false);
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![identity.clone()]),
        Ok(vec![clock(true, "2020-01-01T06:00:00Z")]),
        Ok(vec![pressure.clone()]),
        Ok(vec![layout]),
        Ok(vec![pressure.clone()]),
        Ok(vec![option_row()]),
        Ok(vec![pressure.clone()]),
        Ok(vec![]),
        Ok(vec![pressure.clone()]),
        Ok(vec![forced_row()]),
        Ok(vec![pressure]),
        Ok(vec![]),
        Ok(vec![clock(true, "2020-01-01T06:00:01Z")]),
        Ok(vec![identity.clone()]),
    ]
}

fn capture(io: FakeRead, caller: &CollectionBudget) -> Scripted<QueryPlanPoint> {
    scripted(RECIPE, io, QueryPlanPoint::Tuning, &CollectionSubject::Database, caller, None).unwrap()
}
fn capture_with_replies(rows: Replies, caller: &CollectionBudget) -> Scripted<QueryPlanPoint> {
    capture(FakeRead::new(rows).with_generation(1), caller)
}

#[tokio::test]
async fn boxed_tuning_retains_local_database_authority_and_uses_the_existing_native_fact_decoder() {
    let budget = CollectionBudget::default();
    let mut capture = capture_with_replies(replies(), &budget);
    let frame = capture.observe().await.unwrap();
    assert_eq!(frame.target.database().unwrap().incarnation, None);
    assert!(matches!(
        frame.partition,
        SourcePartition::InstanceLocal { member: Some(ref member), .. } if member.kind == SharedResourceKind::Instance
    ));
    let QueryPlanRows::Tuning(rows) = &frame.rows else { panic!("tuning rows") };
    let forced = rows
        .iter()
        .find_map(|row| match row {
            TuningRow::ForcedPlan(forced) => Some(forced),
            _ => None,
        })
        .unwrap();
    assert_eq!(forced.plan_scope, QueryStoreScope::Local);
    assert_eq!(forced.forcing.as_deref(), Some("MANUAL"));
    assert_eq!(forced.failures, Counter::new(0));
    assert_eq!(forced.reset, ResetMarker::Unknown);
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.query_count(), 19);
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    assert_eq!(capture.trace.closed.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        capture.trace.calls.lock().unwrap().iter().filter(|call| call.sql.contains("force_failure_count")).count(),
        1
    );
    assert!(
        capture.trace.calls.lock().unwrap().iter().all(|call| !call.sql.contains("dm_user_db_resource_governance"))
    );
}

#[tokio::test]
async fn completed_permission_failures_preserve_independent_tuning_facts() {
    let mut rows = replies();
    rows[10] = Err(refusal(ErrorCode::PermissionDenied, 300));
    let mut capture = capture_with_replies(rows, &CollectionBudget::default());
    let frame = capture.observe().await.unwrap();
    assert_eq!(frame.sources[1].state, SourceState::Unavailable);
    assert_eq!(frame.sources[1].error_code, Some(ErrorCode::PermissionDenied));
    assert!(!frame.sources[1].complete_scope);
    let QueryPlanRows::Tuning(records) = &frame.rows else { panic!() };
    assert!(records.iter().any(|row| matches!(row, TuningRow::ForcedPlan(_))));
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn azure_tuning_keeps_its_existing_guid_physical_primary_and_pressure_authority() {
    let identity = crate::query_store::window_sql::tests::azure_row();
    let rows = azure_replies();
    let budget = CollectionBudget::default();
    let mut original = capture_with_replies(rows, &budget);
    let frame = original.observe().await.unwrap();
    assert_eq!(frame.partition, SourcePartition::Target);
    assert_eq!(frame.target.database().unwrap().incarnation, identity.str("incarnation"));
    assert!(original.verify().await.unwrap());
    assert_eq!(original.query_count(), 15);
    assert_eq!(original.close().await, SourceShutdown::Quiescent);
    assert!(
        original.trace.calls.lock().unwrap().iter().any(|call| call.sql.contains("sys.dm_user_db_resource_governance"))
    );
    assert!(original.trace.calls.lock().unwrap().iter().all(|call| !call.sql.contains("sys.database_recovery_status")));
    for (field, value) in [
        ("incarnation", Val::Null),
        ("physical_incarnation", Val::Null),
        ("updateability", Val::Text("READ_ONLY".into())),
    ] {
        let mut invalid = capture_with_replies(
            vec![Ok(vec![Rec::of(&[("edition", Val::Int(5))])]), Ok(vec![replace(&identity, &[(field, value)])])],
            &budget,
        );
        assert!(invalid.observe().await.is_err(), "{field}");
        assert_eq!(invalid.query_count(), 2);
        assert_eq!(invalid.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn cancellation_or_unconfirmed_native_work_stops_siblings_and_preserves_original_shutdown() {
    let budget = CollectionBudget::default();
    for stop in [
        CollectionStop::TimedOut,
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::Pressure,
    ] {
        let mut rows = replies();
        rows[10] = Err(ReadError::Stopped(stop));
        let mut io = FakeRead::new(rows).with_generation(1);
        let shutdown = if stop == CollectionStop::CancellationUnconfirmed {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        };
        io.shutdown = shutdown;
        let mut capture = capture(io, &budget);
        assert_eq!(CollectionStop::from_error(&capture.observe().await.err().unwrap()), stop);
        assert_eq!(capture.query_count(), 11);
        assert_eq!(capture.close().await, shutdown);
        assert_eq!(capture.trace.closed.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn missing_or_readonly_local_authority_never_dispatches_tuning_inventory() {
    let budget = CollectionBudget::default();
    for (field, value) in [
        ("database_guid", Val::Null),
        ("recovery_fork_guid", Val::Null),
        ("updateability", Val::Null),
        ("updateability", Val::Text("READ_ONLY".into())),
    ] {
        let mut rows = replies();
        rows[3] = Ok(vec![replace(&authority("2020-01-01T06:00:00Z"), &[(field, value)])]);
        let mut capture = capture_with_replies(rows, &budget);
        assert!(capture.observe().await.is_err(), "{field}");
        assert_eq!(capture.query_count(), 4);
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
    let mut capture = capture(FakeRead::new(replies()).without_generation(), &budget);
    assert!(capture.observe().await.is_err());
    assert_eq!(capture.query_count(), 4);
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn selected_boxed_tuning_does_not_admit_azure_only_plan_cache() {
    let budget = CollectionBudget::default();
    let io = FakeRead::new(vec![Ok(vec![Rec::of(&[("edition", Val::Int(3))])])]).with_generation(1);
    let (point, database) = (QueryPlanPoint::CacheSummary, CollectionSubject::Database);
    let mut capture = scripted("mssql.plan-cache-summary", io, point, &database, &budget, None).unwrap();
    assert_eq!(capture.observe().await.err().unwrap().code, ErrorCode::Unsupported);
    assert_eq!(capture.query_count(), 1);
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn final_database_process_role_clock_or_socket_changes_withhold_source_completion() {
    let budget = CollectionBudget::default();
    for (field, value) in [
        ("database_guid", Val::Text("replacement".into())),
        ("database_file_guid", Val::Text("replacement".into())),
        ("recovery_fork_guid", Val::Text("replacement".into())),
        ("selected_database_id", Val::Int(8)),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("observed_at", Val::Text("2020-01-01T06:00:00Z".into())),
    ] {
        let mut rows = replies();
        rows[18] = Ok(vec![replace(&authority("2020-01-01T06:00:02Z"), &[(field, value)])]);
        let mut capture = capture_with_replies(rows, &budget);
        capture.observe().await.unwrap();
        assert!(!matches!(capture.verify().await, Ok(true)), "{field}");
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
    let mut backwards = replies();
    backwards[4] = Ok(vec![clock(true, "2019-12-31T23:59:59Z")]);
    let mut backwards = capture_with_replies(backwards, &budget);
    assert_eq!(CollectionStop::from_error(&backwards.observe().await.err().unwrap()), CollectionStop::SourceChanged);
    assert_eq!(backwards.close().await, SourceShutdown::Quiescent);
    let mut rows = replies();
    rows[17] = Ok(vec![epoch(101)]);
    let mut restarted = capture_with_replies(rows, &budget);
    restarted.observe().await.unwrap();
    assert!(!matches!(restarted.verify().await, Ok(true)));
    assert_eq!(restarted.close().await, SourceShutdown::Quiescent);
    let io = FakeRead::new(replies()).with_generation(1).change_generation_at(17);
    let mut capture = capture(io, &budget);
    capture.observe().await.unwrap();
    assert!(!matches!(capture.verify().await, Ok(true)));
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unknown_replica_attribution_remains_a_partial_positive_fact() {
    let mut rows = replies();
    rows[6] = Ok(vec![layout_row()]);
    let mut capture = capture_with_replies(rows, &CollectionBudget::default());
    let frame = capture.observe().await.unwrap();
    let forced =
        frame.sources.iter().find(|source| source.source == read_sources::query_store::FORCED_PLANS.id).unwrap();
    assert_eq!(forced.state, SourceState::Partial);
    assert!(!forced.complete_scope);
    let QueryPlanRows::Tuning(records) = &frame.rows else { panic!() };
    assert!(records.iter().any(|row| matches!(
        row,
        TuningRow::ForcedPlan(forced) if forced.plan_scope == QueryStoreScope::Unknown
    )));
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}

#[test]
fn native_query_row_byte_and_deadline_limits_intersect_the_callers_independent_bounds() {
    let upper = bounded(RECIPE, &CollectionBudget::upper_limits());
    assert_eq!(upper.max_queries, 19 + crate::read::ReadSession::SESSION_SETUP_QUERIES);
    assert_eq!(upper.max_snapshot_rows, 128);
    assert_eq!(upper.page_rows, 32);
    assert_eq!(upper.page_bytes, 64 * 1024);
    assert_eq!(upper.total_bytes, 256 * 1024);
    assert_eq!(upper.statement_timeout_ms, 1000);
    assert_eq!(upper.total_timeout_ms, 15000);
    let requested = CollectionBudget {
        max_queries: 7,
        max_snapshot_rows: 4,
        page_rows: 1,
        page_bytes: 1024,
        total_bytes: 2048,
        max_pages: 3,
        statement_timeout_ms: 20,
        total_timeout_ms: 40,
        ..Default::default()
    };
    assert_eq!(bounded(RECIPE, &requested), requested);
}

#[tokio::test]
async fn a_caller_query_cap_cannot_be_extended_to_finish_the_local_authority_check() {
    let budget = CollectionBudget { max_queries: 19, ..Default::default() };
    let mut capture = capture_with_replies(replies(), &budget);
    capture.observe().await.unwrap();
    assert_eq!(CollectionStop::from_error(&capture.verify().await.err().unwrap()), CollectionStop::QueryLimit);
    assert_eq!(capture.query_count(), 18);
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn native_tuning_points_keep_unknown_plan_scopes_partial_including_empty_reads() {
    for partitioned in [false, true] {
        let mut metadata = FakeRead::new(vec![Ok(vec![replace(
            &layout_row(),
            &[("runtime_replica", Val::Int(i64::from(partitioned)))],
        )])]);
        let layout = Layout::read(&mut metadata).await.unwrap();
        assert_eq!(metadata.calls.len(), 1);
        for (kind, row) in [(Kind::Recommendations, recommendation_row()), (Kind::ForcedPlans, forced_row())] {
            for rows in [vec![row], Vec::new()] {
                let count = rows.len();
                let mut reader = FakeRead::new(vec![Ok(rows)]);
                let records = crate::query_store::tuning::read_kind(&mut reader, kind, &layout, 10)
                    .await
                    .unwrap()
                    .expect("supported native source")
                    .rows;
                assert_eq!(records.len(), count);
                assert_eq!(
                    kind.has_complete_attribution(&layout.plan_scope(), &records),
                    !partitioned,
                    "an empty unqualified read does not prove attribution absence"
                );
                for record in records {
                    let scope = match &record {
                        TuningRow::Recommendation(value) => &value.plan_scope,
                        TuningRow::ForcedPlan(value) => &value.plan_scope,
                        _ => panic!("native plan fact"),
                    };
                    assert_eq!(*scope, if partitioned { QueryStoreScope::Unknown } else { QueryStoreScope::Local });
                    assert_eq!(record.evidence().attribution_is_complete(), !partitioned);
                    assert!(record.evidence().is_valid(), "positive facts stay usable as independent native context");
                }
                assert_eq!(reader.calls.len(), 1, "scope qualification never adds native queries");
            }
        }
    }
}
