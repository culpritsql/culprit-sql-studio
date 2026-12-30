//! Composed SQL Server Tuning and Plan Cache Summary tests driven through the installed SQL Server binding.

use culprit_core::telemetry::NativeDataset;
use culprit_model::Counter;
use culprit_mssql::{dataset::MssqlDataset, query_store::reads::replicas::fixture::row as replica};

use super::*;
use crate::mssql::{EngineFact, MssqlFact};
use culprit_model::{
    coverage::SourceState,
    error::ErrorCode,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    time::{ResetMarker, SourceContinuity},
};
use culprit_mssql_portable::reports::tuning::QueryStoreScope;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::Tuning,
        ))),
        budget: CollectionBudget::default(),
    }
}

fn edition(value: i64) -> NativeRow {
    NativeRow::of(&[("edition", Val::Int(value))])
}

fn clock(metadata: bool, at: &str) -> NativeRow {
    NativeRow::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(i64::from(metadata)))])
}

fn azure_pressure() -> NativeRow {
    NativeRow::of(&[
        ("sample_at", Val::Text("2020-01-01T06:01:30Z".into())),
        ("engine_edition", Val::Int(5)),
        ("database_edition", Val::Text("General Purpose".into())),
        ("replica_id", Val::Null),
        ("replica_role", Val::Int(0)),
        ("avg_cpu_percent", Val::Float(0.0)),
        ("avg_data_io_percent", Val::Float(10.0)),
        ("avg_log_write_percent", Val::Float(10.0)),
        ("avg_memory_usage_percent", Val::Null),
        ("max_worker_percent", Val::Float(10.0)),
        ("max_session_percent", Val::Float(30.0)),
        ("xtp_storage_percent", Val::Float(0.0)),
        ("avg_instance_cpu_percent", Val::Float(10.0)),
        ("avg_instance_memory_percent", Val::Float(40.0)),
        ("cpu_limit", Val::Float(10.0)),
        ("dtu_limit", Val::Null),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
    ])
}

fn authority(at: &str) -> NativeRow {
    replace(&database_context(3), &[("observed_at", Val::Text(at.into()))])
}

fn layout_row() -> NativeRow {
    NativeRow::of(&[
        ("automatic_tuning", Val::Int(1)),
        ("recommendations", Val::Int(1)),
        ("query_store", Val::Int(1)),
        ("forcing_type", Val::Int(1)),
        ("runtime_replica", Val::Int(1)),
        ("hints", Val::Int(1)),
        ("hint_replica", Val::Int(1)),
        ("hint_source", Val::Int(1)),
        ("no_secondary", Val::Int(0)),
    ])
}

/// Nobody can say then whose a plan is.
pub(super) fn two_replica_groups() -> Vec<NativeRow> {
    vec![replica(1, 1, None), replica(2, 2, Some("a-secondary"))]
}

fn option_row() -> NativeRow {
    NativeRow::of(&[
        ("name", Val::Text("FORCE_LAST_GOOD_PLAN".into())),
        ("desired_state_desc", Val::Text("ON".into())),
        ("actual_state_desc", Val::Text("OFF".into())),
        ("reason_desc", Val::Text("DISABLED".into())),
    ])
}

fn forced_row() -> NativeRow {
    NativeRow::of(&[
        ("query_id", Val::Int(3)),
        ("plan_id", Val::Int(9)),
        ("force_failure_count", Val::Int(9_007_199_254_740_993)),
        ("last_force_failure_reason_desc", Val::Text("NO_PLAN".into())),
        ("last_execution", Val::Text("2020-01-01T00:00:00Z".into())),
        ("forcing", Val::Text("MANUAL".into())),
    ])
}

fn azure_identity_row() -> NativeRow {
    NativeRow::of(&[
        ("database_name", Val::Text("culprit_demo".into())),
        ("engine_edition", Val::Int(5)),
        ("page_server_read_availability", Val::Int(0)),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("native_identity_rows", Val::Int(1)),
        ("incarnation", Val::Text("logical-database-guid".into())),
        ("physical_incarnation", Val::Text("physical-database-guid".into())),
        ("window_clock", Val::Text("2020-01-01T07:00:00Z".into())),
        ("intervals_retained", Val::Int(1)),
        ("native_intervals", Val::Text("<intervals><interval id=\"1\" starts=\"2020-01-01T06:00:00Z\" ends=\"2020-01-01T07:00:00Z\"/></intervals>".into())),
        ("window_start", Val::Text("2020-01-01T06:00:00Z".into())),
        ("window_end", Val::Text("2020-01-01T07:00:00Z".into())),
        ("window_hours", Val::Float(1.0)),
        ("wait_stats_capture_mode_desc", Val::Text("ON".into())),
    ])
}

fn replies() -> Replies {
    let layout = replace(&layout_row(), &[("runtime_replica", Val::Int(0))]);
    let forced =
        replace(&forced_row(), &[("force_failure_count", Val::Int(0)), ("last_force_failure_reason_desc", Val::Null)]);
    vec![
        Ok(vec![edition(3)]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:00Z")]),
        Ok(vec![clock(true, "2020-01-01T06:00:00Z")]),
        Ok(vec![instance_pressure()]),
        Ok(vec![layout]),
        Ok(vec![instance_pressure()]),
        Ok(vec![option_row()]),
        Ok(vec![instance_pressure()]),
        Ok(vec![]),
        Ok(vec![instance_pressure()]),
        Ok(vec![forced]),
        Ok(vec![instance_pressure()]),
        Ok(vec![]),
        Ok(vec![clock(true, "2020-01-01T06:00:01Z")]),
        Ok(vec![instance_metadata()]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority("2020-01-01T06:00:02Z")]),
    ]
}

#[tokio::test]
async fn boxed_tuning_retains_local_database_authority_and_uses_the_existing_native_fact_decoder() {
    let (mut source, trace) = source(replies(), &request(), Some(1));
    let description = source.describe().await.unwrap();
    let owner = description.snapshot_read_context().unwrap();
    assert!(owner.has_qualified_local_owner());
    assert_eq!(description.target.database().unwrap().incarnation, None);
    assert!(matches!(
        description.partition,
        SourcePartition::InstanceLocal { member: Some(ref member), .. } if member.kind == SharedResourceKind::Instance
    ));
    assert_eq!(description.continuity, SourceContinuity::Unverified);
    let records = drain_stream(source.as_mut(), TelemetryStream::TuningObservations).await;
    let forced = records
        .iter()
        .find_map(|record| match record {
            TelemetryRecord::Tuning(OwnStateObservation {
                fact: EngineFact::Mssql(MssqlFact::MssqlTuningForcedPlan(forced)),
                ..
            }) => Some(forced),
            _ => None,
        })
        .unwrap();
    assert_eq!(forced.plan_scope, QueryStoreScope::Local);
    assert_eq!(forced.forcing.as_deref(), Some("MANUAL"));
    assert_eq!(forced.failures, Counter::new(0));
    assert_eq!(forced.reset, ResetMarker::Unknown);
    for record in records {
        export_roundtrip(&description, "boxed-tuning", record);
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 19);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
    let sql = trace_sql(&trace);
    assert_eq!(sql.iter().filter(|sql| sql.contains("force_failure_count")).count(), 1);
    assert!(sql.iter().all(|sql| !sql.contains("dm_user_db_resource_governance")));
}

#[tokio::test]
async fn completed_permission_failures_and_unknown_replica_attribution_preserve_independent_facts() {
    let mut rows = replies();
    rows[10] = Err(scripted::refusal(ErrorCode::PermissionDenied, 300));
    let (mut source, _) = source(rows, &request(), Some(1));
    let description = source.describe().await.unwrap();
    let coverage = &description.observation.snapshot().unwrap().sources;
    assert_eq!(coverage[1].state, SourceState::Unavailable);
    assert_eq!(coverage[1].error_code, Some(ErrorCode::PermissionDenied));
    assert!(!coverage[1].complete_scope);
    assert!(drain_stream(source.as_mut(), TelemetryStream::TuningObservations).await.iter().any(|row| matches!(
        row,
        TelemetryRecord::Tuning(OwnStateObservation {
            fact: EngineFact::Mssql(MssqlFact::MssqlTuningForcedPlan(_)),
            ..
        })
    )));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut rows = replies();
    rows[6] = Ok(vec![layout_row()]);
    rows.insert(7, Ok(two_replica_groups()));
    let (mut source, _) = self::source(rows, &request(), Some(1));
    let description = source.describe().await.unwrap();
    let forced = description
        .observation
        .snapshot()
        .unwrap()
        .sources
        .iter()
        .find(|source| source.source == culprit_mssql::read_sources::query_store::FORCED_PLANS.id)
        .unwrap();
    assert_eq!(forced.state, SourceState::Partial);
    assert!(!forced.complete_scope);
    assert!(drain_stream(source.as_mut(), TelemetryStream::TuningObservations).await.iter().any(|row| matches!(
        row,
        TelemetryRecord::Tuning(OwnStateObservation {
            fact: EngineFact::Mssql(MssqlFact::MssqlTuningForcedPlan(forced)),
            ..
        }) if forced.plan_scope == QueryStoreScope::Unknown
    )));
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn azure_tuning_keeps_its_existing_guid_physical_primary_and_pressure_authority() {
    let identity = azure_identity_row();
    let layout = replace(&layout_row(), &[("runtime_replica", Val::Int(0))]);
    let pressure = azure_pressure();
    let rows = vec![
        Ok(vec![edition(5)]),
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
    ];
    let (mut original, trace) = source(rows, &request(), Some(1));
    let description = original.describe().await.unwrap();
    assert_eq!(description.partition, SourcePartition::Target);
    assert_eq!(description.target.database().unwrap().incarnation.as_deref(), Some("logical-database-guid"));
    drain_stream(original.as_mut(), TelemetryStream::TuningObservations).await;
    assert_eq!(original.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(original.query_count(), 15);
    assert_eq!(original.close().await, SourceShutdown::Quiescent);
    let sql = trace_sql(&trace);
    assert!(sql.iter().any(|sql| sql.contains("sys.dm_user_db_resource_governance")));
    assert!(sql.iter().all(|sql| !sql.contains("sys.database_recovery_status")));
    for (field, value) in [
        ("incarnation", Val::Null),
        ("physical_incarnation", Val::Null),
        ("updateability", Val::Text("READ_ONLY".into())),
    ] {
        let (mut invalid, _) =
            source(vec![Ok(vec![edition(5)]), Ok(vec![replace(&identity, &[(field, value)])])], &request(), Some(1));
        assert!(invalid.describe().await.is_err(), "{field}");
        assert_eq!(invalid.query_count(), 2);
        assert_eq!(invalid.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn cancellation_missing_authority_wrong_selection_final_changes_and_query_cap_hold() {
    for stop in [
        CollectionStop::TimedOut,
        CollectionStop::Cancelled,
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::Pressure,
    ] {
        let mut rows = replies();
        rows[10] = Err(ScriptError::Stopped(stop));
        let shutdown = if stop == CollectionStop::CancellationUnconfirmed {
            SourceShutdown::Unconfirmed
        } else {
            SourceShutdown::Quiescent
        };
        let (mut source, trace) = source(rows, &request(), Some(1));
        if stop == CollectionStop::CancellationUnconfirmed {
            trace.unconfirmed_shutdown();
        }
        assert_eq!(CollectionStop::from_error(&source.describe().await.unwrap_err()), stop);
        assert_eq!(source.query_count(), 11);
        assert_eq!(source.close().await, shutdown);
        assert_eq!(trace.close_count(), 1);
    }

    for (field, value) in [
        ("database_guid", Val::Null),
        ("recovery_fork_guid", Val::Null),
        ("updateability", Val::Null),
        ("updateability", Val::Text("READ_ONLY".into())),
    ] {
        let mut rows = replies();
        rows[3] = Ok(vec![replace(&authority("2020-01-01T06:00:00Z"), &[(field, value)])]);
        let (mut source, _) = source(rows, &request(), Some(1));
        assert!(source.describe().await.is_err(), "{field}");
        assert_eq!(source.query_count(), 4);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let (mut missing_gen, _) = source(replies(), &request(), None);
    assert!(missing_gen.describe().await.is_err());
    assert_eq!(missing_gen.query_count(), 4);
    assert_eq!(missing_gen.close().await, SourceShutdown::Quiescent);

    let mut wrong = request();
    wrong.selection = CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
        MssqlDataset::PlanCacheSummary,
    )));
    let (mut source, _) = source(vec![Ok(vec![edition(3)])], &wrong, Some(1));
    assert_eq!(source.describe().await.unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(source.query_count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut shared = request();
    shared.subject = CollectionSubject::Shared {
        resource: SharedResourceIdentity {
            engine: engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("native-instance"),
            native: NativeIdentity::new("native-process"),
        },
    };
    let (driver, _) = scripted::provider("fixture.invalid", 1433, Some(1), vec![]).unwrap();
    assert!(MssqlBinding::bind(driver).telemetry_source(TelemetryRequest::Ordinary(&shared)).is_err());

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
        let (mut source, _) = self::source(rows, &request(), Some(1));
        source.describe().await.unwrap();
        drain_stream(source.as_mut(), TelemetryStream::TuningObservations).await;
        assert!(!matches!(source.finish().await, Ok(SourceCompletion::Verified)), "{field}");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    let mut backwards = replies();
    backwards[4] = Ok(vec![clock(true, "2019-12-31T23:59:59Z")]);
    let (mut backwards, _) = self::source(backwards, &request(), Some(1));
    assert_eq!(CollectionStop::from_error(&backwards.describe().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(backwards.close().await, SourceShutdown::Quiescent);

    let mut rows = replies();
    rows[17] = Ok(vec![instance_epoch(101)]);
    let (mut source, _) = self::source(rows, &request(), Some(1));
    source.describe().await.unwrap();
    drain_stream(source.as_mut(), TelemetryStream::TuningObservations).await;
    assert!(!matches!(source.finish().await, Ok(SourceCompletion::Verified)));
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let (mut changed_socket, trace) = self::source(replies(), &request(), Some(1));
    trace.change_generation_at(17);
    changed_socket.describe().await.unwrap();
    drain_stream(changed_socket.as_mut(), TelemetryStream::TuningObservations).await;
    assert!(!matches!(changed_socket.finish().await, Ok(SourceCompletion::Verified)));
    assert_eq!(changed_socket.close().await, SourceShutdown::Quiescent);

    let mut capped = request();
    capped.budget.max_queries = 19;
    let (mut source, _) = self::source(replies(), &capped, Some(1));
    source.describe().await.unwrap();
    drain_stream(source.as_mut(), TelemetryStream::TuningObservations).await;
    assert_eq!(CollectionStop::from_error(&source.finish().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 18);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
