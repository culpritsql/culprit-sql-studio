//! Composed SQL Server pool-settings tests driven through the installed SQL Server binding.

use culprit_mssql::resources::pool::settings::MSSQL_POOL_SETTING_NAMES;

use super::*;
use culprit_model::{
    coverage::SourceState,
    error::{Error, ErrorCode},
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionSubject, CollectionTarget, SourcePartition, SourceShutdown, TelemetryStream,
};

const MEMBER: &str = "2020-01-01T06:00:00Z";
const FROM: &str = "2020-01-01T06:00:01Z";
const POINT: &str = "2020-01-01T06:00:02Z";
const UNTIL: &str = "2020-01-01T06:00:03Z";
const FINAL: &str = "2020-01-01T06:00:04Z";

fn target() -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: engine_ids::MSSQL,
        kind: SharedResourceKind::Pool,
        namespace: NativeIdentity::new("fixture-server").qualified("kind", "azure-sql-logical-server"),
        native: NativeIdentity::new("fixture-pool"),
    }
}

fn request(total: u32) -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Shared { resource: target() },
        selection: culprit_core::facts::mssql::resource_pool_settings_selection(),
        budget: CollectionBudget { max_queries: total, ..Default::default() },
    }
}

fn database_request(total: u32) -> CollectionRequest {
    CollectionRequest { subject: CollectionSubject::Database, ..request(total) }
}

fn settings_member(at: &str) -> NativeRow {
    NativeRow::of(&[
        ("server_name", Val::Text("fixture-server".into())),
        ("database_name", Val::Text("fixture-db".into())),
        ("elastic_pool_visibility", Val::Int(0)),
        ("pool_name", Val::Text("fixture-pool".into())),
        ("incarnation", Val::Text("11111111-1111-1111-1111-111111111111".into())),
        ("physical_incarnation", Val::Text("22222222-2222-2222-2222-222222222222".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("cpu_limit", Val::Float(4.0)),
        ("dtu_limit", Val::Null),
        ("observed_at", Val::Text(at.into())),
    ])
}

fn settings_point(at: &str) -> NativeRow {
    let base = settings_member(at);
    let mut cols: Vec<(String, Val)> = base.columns().map(|(k, v)| (k.to_owned(), v.clone())).collect();
    cols.extend([
        ("selected_database_id".into(), Val::Int(7)),
        ("database_id".into(), Val::Int(7)),
        ("min_cpu".into(), Val::Int(0)),
        ("max_cpu".into(), Val::Int(80)),
        ("cap_cpu".into(), Val::Int(100)),
        ("min_memory".into(), Val::Null),
        ("max_memory".into(), Val::Int(75)),
        ("pool_max_io".into(), Val::Int(2048)),
    ]);
    let refs: Vec<(&str, Val)> = cols.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    NativeRow::of(&refs)
}

fn settings_layout() -> Vec<NativeRow> {
    MSSQL_POOL_SETTING_NAMES
        .into_iter()
        .map(|name| {
            NativeRow::of(&[
                ("name", Val::Text(name.into())),
                ("system_type_id", Val::Int(if matches!(name, "min_cpu" | "max_cpu" | "cap_cpu") { 48 } else { 56 })),
            ])
        })
        .collect()
}

fn clock(at: &str) -> NativeRow {
    NativeRow::of(&[("observed_at", Val::Text(at.into())), ("metadata_visibility", Val::Int(0))])
}

fn pressure() -> NativeRow {
    NativeRow::of(&[
        ("sample_at", Val::Text(MEMBER.into())),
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
        ("observed_at", Val::Text(FROM.into())),
    ])
}

fn replies() -> Replies {
    vec![
        Ok(vec![NativeRow::of(&[("edition", Val::Int(5))])]),
        Ok(vec![settings_member(MEMBER)]),
        Ok(vec![clock(FROM)]),
        Ok(vec![pressure()]),
        Ok(settings_layout()),
        Ok(vec![settings_point(POINT)]),
        Ok(vec![clock(UNTIL)]),
        Ok(vec![settings_member(FINAL)]),
    ]
}

fn database_replies(pooled: bool) -> Replies {
    let mut rows = replies();
    if !pooled {
        for index in [1, 5, 7] {
            let values = rows[index].as_mut().unwrap();
            values[0] = replace(&values[0], &[("pool_name", Val::Null)]);
        }
    }
    rows
}

#[tokio::test]
async fn pool_settings_reuse_state_owner_with_nine_total_dispatches_original_header_and_no_database_projection() {
    let (mut source, _) = source(replies(), &request(9), None);
    assert_eq!(source.query_count(), 0);
    let original = source.describe().await.unwrap();
    assert!(original.partition_is_consistent());
    assert_eq!(original.partition, SourcePartition::Target);
    assert_eq!(original.target, CollectionTarget::Shared(target()));
    let membership = mssql_pool_settings_membership(&original).unwrap().unwrap();
    assert_eq!(membership.member_observed_at, "2020-01-01T06:00:00.000000000Z");
    assert_eq!(membership.point.as_ref().unwrap().observed_at, "2020-01-01T06:00:02.000000000Z");
    assert_eq!(membership.point.as_ref().unwrap().database_id, 7);
    let rows = drain_stream(source.as_mut(), TelemetryStream::SettingObservations).await;
    assert_eq!(rows.len(), 6);
    for row in rows {
        let TelemetryRecord::Setting(value) = &row else { panic!() };
        assert!(original.accepts_setting(value));
        assert!(
            culprit_mssql::catalog::settings::project_observation(value).is_none(),
            "a pool configuration cannot grade the routed database"
        );
        export_roundtrip(&original, "pool-original", row);
    }
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 8, "one independently counted SET makes total9");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn pool_page_charges_the_original_envelope_before_advancing_its_cursor() {
    let (mut baseline, _) = source(replies(), &request(9), None);
    baseline.describe().await.unwrap();
    let rows = drain_stream(baseline.as_mut(), TelemetryStream::SettingObservations).await;
    assert_eq!(baseline.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(baseline.close().await, SourceShutdown::Quiescent);

    let charged = |row: &TelemetryRecord| (serde_json::to_vec(row).unwrap().len() + 4096) as u32;
    let first = charged(&rows[0]);
    let first_two = first + charged(&rows[1]);
    for (bytes, count) in [(first - 1, 0), (first, 1), (first_two - 1, 1), (first_two, 2)] {
        let mut req = request(9);
        req.budget.page_bytes = bytes;
        let (mut source, _) = source(replies(), &req, None);
        source.describe().await.unwrap();
        match source.read_page(TelemetryStream::SettingObservations, None).await.unwrap() {
            CollectionRead::Stopped(CollectionStop::ByteLimit) => assert_eq!(count, 0),
            CollectionRead::Page { records, next_cursor } => {
                assert!(count > 0);
                assert_eq!(records, rows[..count]);
                assert_eq!(next_cursor, Some(count.to_string()));
            }
            other => panic!("unexpected pool settings page {other:?}"),
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn denied_layout_budget_eight_final_changes_clock_subjects_and_cancellation_hold() {
    for denied in [false, true] {
        let mut rows = replies();
        rows[4] = if denied {
            Err(ScriptError::Source(Error::new(ErrorCode::PermissionDenied, "owned denial")))
        } else {
            Ok(vec![])
        };
        let _ = rows.remove(5);
        let (mut source, _) = source(rows, &request(9), None);
        let original = source.describe().await.unwrap();
        let membership = mssql_pool_settings_membership(&original).unwrap().unwrap();
        assert!(membership.point.is_none());
        let native = original.observation.snapshot().unwrap();
        assert_eq!(native.records, 0);
        assert_eq!(native.sources[0].state, SourceState::Unavailable);
        assert_eq!(
            native.sources[0].error_code,
            Some(if denied { ErrorCode::PermissionDenied } else { ErrorCode::Unsupported })
        );
        assert!(!native.sources[0].complete_scope);
        assert!(drain_stream(source.as_mut(), TelemetryStream::SettingObservations).await.is_empty());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 7);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    for total in [8, 9] {
        let (mut source, _) = source(replies(), &request(total), None);
        source.describe().await.unwrap();
        drain_stream(source.as_mut(), TelemetryStream::SettingObservations).await;
        if total == 8 {
            assert_eq!(CollectionStop::from_error(&source.finish().await.unwrap_err()), CollectionStop::QueryLimit);
            assert_eq!(source.query_count(), 7);
        } else {
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
            assert_eq!(source.query_count(), 8);
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    for (name, value) in [
        ("server_name", Val::Text("foreign-server".into())),
        ("pool_name", Val::Text("foreign-pool".into())),
        ("incarnation", Val::Text("33333333-3333-3333-3333-333333333333".into())),
        ("physical_incarnation", Val::Text("44444444-4444-4444-4444-444444444444".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("observed_at", Val::Text(POINT.into())),
    ] {
        let mut rows = replies();
        rows[7] = Ok(vec![replace(&settings_member(FINAL), &[(name, value)])]);
        let (mut source, _) = source(rows, &request(9), None);
        source.describe().await.unwrap();
        drain_stream(source.as_mut(), TelemetryStream::SettingObservations).await;
        assert!(!matches!(source.finish().await, Ok(SourceCompletion::Verified)), "{name}");
        assert_eq!(source.query_count(), 8);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    for at in [UNTIL, FINAL] {
        let mut rows = replies();
        rows[7] = Ok(vec![settings_member(at)]);
        let (mut source, _) = source(rows, &request(9), None);
        source.describe().await.unwrap();
        drain_stream(source.as_mut(), TelemetryStream::SettingObservations).await;
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    for change in ["clock", "database"] {
        let mut rows = replies();
        rows[5] = Ok(vec![if change == "clock" {
            settings_point(MEMBER)
        } else {
            replace(&settings_point(POINT), &[("selected_database_id", Val::Int(8))])
        }]);
        let (mut source, _) = source(rows, &request(9), None);
        assert!(source.describe().await.is_err());
        assert!(source.query_count() <= 7);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    let mut wrong = request(9);
    let CollectionSubject::Shared { resource } = &mut wrong.subject else { panic!() };
    resource.kind = SharedResourceKind::Instance;
    let (driver, _) = scripted::provider("fixture.invalid", 1433, None, vec![]).unwrap();
    assert!(MssqlBinding(driver).telemetry_source(culprit_core::TelemetryRequest::Ordinary(&wrong)).is_err());

    for unpooled in [false, true] {
        let mut rows = replies();
        if unpooled {
            rows[1] = Ok(vec![replace(&settings_member(MEMBER), &[("pool_name", Val::Null)])]);
        } else {
            rows[0] = Ok(vec![NativeRow::of(&[("edition", Val::Int(3))])]);
        }
        let (mut source, _) = source(rows, &request(9), None);
        assert!(source.describe().await.is_err());
        assert_eq!(source.query_count(), if unpooled { 2 } else { 1 });
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    let mut cancelled = replies();
    cancelled[5] = Err(ScriptError::Stopped(CollectionStop::CancellationUnconfirmed));
    let (mut source, trace) = source(cancelled, &request(9), None);
    trace.unconfirmed_shutdown();
    assert_eq!(
        CollectionStop::from_error(&source.describe().await.unwrap_err()),
        CollectionStop::CancellationUnconfirmed
    );
    assert_eq!(source.query_count(), 6);
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
}

#[tokio::test]
async fn database_pool_settings_membership_drift_and_optional_elastic_failures_hold() {
    for pooled in [false, true] {
        let (mut source, _) = source(database_replies(pooled), &database_request(9), None);
        let original = source.describe().await.unwrap();
        let CollectionTarget::Database(database) = &original.target else { panic!() };
        assert_eq!(database.database, "fixture-db");
        assert_eq!(database.incarnation.as_deref(), Some("11111111-1111-1111-1111-111111111111"));
        let membership = mssql_pool_settings_membership(&original).unwrap().unwrap();
        assert_eq!(&membership.database, database);
        assert_eq!(original.snapshot_read_context().unwrap().database_writable, Some(true));
        assert_eq!(membership.elastic_pool.is_some(), pooled);
        assert_eq!(drain_stream(source.as_mut(), TelemetryStream::SettingObservations).await.len(), 6);
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 8, "SET consumes the ninth caller slot");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    let (mut capped, _) = source(database_replies(false), &database_request(8), None);
    capped.describe().await.unwrap();
    drain_stream(capped.as_mut(), TelemetryStream::SettingObservations).await;
    assert_eq!(CollectionStop::from_error(&capped.finish().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(capped.close().await, SourceShutdown::Quiescent);

    for (name, value) in [
        ("database_name", Val::Text("foreign-db".into())),
        ("incarnation", Val::Text("33333333-3333-3333-3333-333333333333".into())),
        ("physical_incarnation", Val::Text("44444444-4444-4444-4444-444444444444".into())),
        ("pool_name", Val::Text("new-membership".into())),
        ("elastic_pool_visibility", Val::Int(2)),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("observed_at", Val::Text(POINT.into())),
    ] {
        let mut rows = database_replies(false);
        let final_row = rows[7].as_mut().unwrap();
        final_row[0] = replace(&final_row[0], &[(name, value)]);
        let (mut source, _) = source(rows, &database_request(9), None);
        source.describe().await.unwrap();
        drain_stream(source.as_mut(), TelemetryStream::SettingObservations).await;
        assert!(!matches!(source.finish().await, Ok(SourceCompletion::Verified)), "{name}");
        assert_eq!(source.query_count(), 8);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    for denied in [false, true] {
        let mut rows = database_replies(false);
        rows[4] = if denied {
            Err(ScriptError::Source(Error::new(ErrorCode::PermissionDenied, "owned denial")))
        } else {
            Ok(vec![])
        };
        let _ = rows.remove(5);
        let (mut source, _) = source(rows, &database_request(9), None);
        let original = source.describe().await.unwrap();
        let membership = mssql_pool_settings_membership(&original).unwrap().unwrap();
        assert!(membership.elastic_pool.is_none() && membership.point.is_none());
        assert_eq!(original.observation.snapshot().unwrap().sources[0].state, SourceState::Unavailable);
        assert!(drain_stream(source.as_mut(), TelemetryStream::SettingObservations).await.is_empty());
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 7);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }

    for (visibility, expected) in [(1, ErrorCode::Unsupported), (2, ErrorCode::PermissionDenied)] {
        let mut rows = database_replies(false);
        for index in [1, 5, 7] {
            let values = rows[index].as_mut().unwrap();
            values[0] = replace(&values[0], &[("elastic_pool_visibility", Val::Int(visibility))]);
        }
        let shared_rows: Replies = rows.iter().map(|row| Ok(row.as_ref().unwrap().clone())).collect();
        let (mut source, _) = source(rows, &database_request(9), None);
        let original = source.describe().await.unwrap();
        let membership = mssql_pool_settings_membership(&original).unwrap().unwrap();
        assert!(membership.elastic_pool.is_none());
        assert_eq!(membership.elastic_pool_error, Some(expected));
        assert_eq!(drain_stream(source.as_mut(), TelemetryStream::SettingObservations).await.len(), 6);
        assert_eq!(original.observation.snapshot().unwrap().sources[0].state, SourceState::Collected);
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.query_count(), 8);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
        let (mut shared, _) = self::source(shared_rows, &request(9), None);
        assert!(shared.describe().await.is_err());
        assert_eq!(shared.query_count(), 2);
        assert_eq!(shared.close().await, SourceShutdown::Quiescent);
    }
}
