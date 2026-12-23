//! Composed SQL Server instance-activity census tests driven through the installed SQL Server binding.

use super::*;
use culprit_model::{
    ActivityScopeBasis, MeasurementScope,
    coverage::SourceState,
    error::ErrorCode,
    error_detail::CollectionStop,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
};
use culprit_mssql::platform::INSTANCE_RESOURCE_EDITIONS;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionBudget, CollectionSubject, CollectionTarget, SourceShutdown, TelemetryStream};

const FROM: &str = "2020-01-01T06:00:00Z";
const UNTIL: &str = "2020-01-01T06:00:01Z";

fn instance_resource() -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("fixture-machine").qualified("kind", "sql-server-network-machine"),
        native: NativeIdentity::new("fixture-machine\\NATIVE").qualified("kind", "sql-server-instance"),
    }
}

fn platform(edition: i64) -> NativeRow {
    replace(
        &instance_metadata(),
        &[("edition", Val::Int(edition)), ("major", Val::Text(if edition == 3 { "16" } else { "12" }.into()))],
    )
}

fn authority(edition: i64, at: &str) -> NativeRow {
    replace(
        &database_context(edition),
        &[("major", Val::Int(if edition == 3 { 16 } else { 12 })), ("observed_at", Val::Text(at.into()))],
    )
}

fn actor(edition: i64, request: i64, database: &str, native_database: i64) -> NativeRow {
    replace(
        &activity_metadata_row(42),
        &[
            ("edition", Val::Int(edition)),
            ("major", Val::Int(if edition == 3 { 16 } else { 12 })),
            ("scope_basis", Val::Int(6)),
            ("request_id", Val::Int(request)),
            ("session_database", Val::Text(database.into())),
            ("request_database_id", Val::Int(native_database)),
            ("elapsed_ms", Val::Int(120_000)),
        ],
    )
}

fn script(edition: i64, rows: Vec<NativeRow>) -> Replies {
    vec![
        Ok(vec![platform(edition)]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority(edition, FROM)]),
        Ok(rows),
        Ok(vec![platform(edition)]),
        Ok(vec![instance_epoch(100)]),
        Ok(vec![authority(edition, UNTIL)]),
    ]
}

fn instance_request(resource: SharedResourceIdentity) -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Shared { resource },
        selection: CollectionSelection::plain_activity(),
        budget: CollectionBudget::default(),
    }
}

#[tokio::test]
async fn actual_reader_uses_all_instance_parameter_preserves_cross_database_mars_and_completes_without_sql_enrichment()
{
    let resource = instance_resource();
    let req = instance_request(resource.clone());
    let (mut source, _) = source(script(8, vec![actor(8, 0, "shop", 7), actor(8, 1, "other_db", 8)]), &req, Some(1));
    let description = source.describe().await.unwrap();
    assert_eq!(description.target, CollectionTarget::Shared(resource));
    assert!(description.has_qualified_instance_activity());
    let native = description.observation.activity().unwrap();
    assert_eq!(native.scope, MeasurementScope::Server);
    assert_eq!(native.database_writable, None);
    let records = drain_stream(source.as_mut(), TelemetryStream::ActivityObservations).await;
    assert_eq!(records.len(), 2);
    for record in &records {
        let TelemetryRecord::Activity(actor) = record else { panic!() };
        assert_eq!(actor.scope, ActivityScopeBasis::InstanceMember);
    }
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn wrong_requested_member_edition_unknown_role_or_native_process_stops_without_promoting_a_database_frame() {
    for case in ["target", "edition", "role", "process", "frame-population"] {
        let mut resource = instance_resource();
        let mut replies = script(8, vec![actor(8, 0, "other_db", 8)]);
        match case {
            "target" => resource.native.id = "different-instance".into(),
            "edition" => replies[0] = Ok(vec![platform(6)]),
            "role" => replies[2] = Ok(vec![replace(&authority(8, FROM), &[("updateability", Val::Null)])]),
            "process" => {
                replies[1] = Ok(vec![replace(&instance_epoch(100), &[("started_at_ticks", Val::Null)])]);
            }
            "frame-population" => {
                replies[3] = Ok(vec![replace(&actor(8, 0, "shop", 7), &[("scope_basis", Val::Int(1))])]);
            }
            _ => unreachable!(),
        }
        let req = instance_request(resource);
        let (mut source, _) = source(replies, &req, Some(1));
        assert!(source.describe().await.is_err(), "{case}");
        assert!(source.query_count() <= 4);
        assert!(source.finish().await.is_err());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn process_role_recovery_or_transport_changes_and_late_errors_do_not_complete_or_reopen_an_instance_census() {
    for case in ["process", "role", "recovery", "transport", "late-error", "caller7"] {
        let mut req = instance_request(instance_resource());
        let mut replies = script(8, vec![actor(8, 0, "other_db", 8)]);
        match case {
            "process" => replies[5] = Ok(vec![instance_epoch(101)]),
            "role" => {
                replies[6] =
                    Ok(vec![replace(&authority(8, UNTIL), &[("updateability", Val::Text("READ_ONLY".into()))])])
            }
            "recovery" => {
                replies[6] = Ok(vec![replace(
                    &authority(8, UNTIL),
                    &[("recovery_fork_guid", Val::Text("another-native-fork".into()))],
                )])
            }
            "late-error" => replies[6] = Err(ScriptError::Stopped(CollectionStop::CancellationUnconfirmed)),
            "caller7" => req.budget.max_queries = 7,
            _ => (),
        }
        let (mut source, _) = stream_source(
            StreamScript {
                replies,
                batches: vec![],
                pause_batches: false,
                unconfirmed_shutdown: case == "late-error",
                generation: Some(1),
                change_generation_at: (case == "transport").then_some(4),
            },
            &req,
        );
        assert!(source.describe().await.is_err(), "{case}");
        if case == "transport" {
            assert_eq!(source.query_count(), 4, "no native dispatch under a replacement transport");
        }
        let count = source.query_count();
        assert!(source.describe().await.is_err());
        assert!(source.finish().await.is_err());
        assert_eq!(source.query_count(), count);
        assert_eq!(
            source.close().await,
            if case == "late-error" { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
        );
    }
}

#[tokio::test]
async fn empty_partial_prefix_and_cancelled_census_keep_native_coverage_and_original_lifecycle_distinct() {
    let req = instance_request(instance_resource());
    for prefix in [false, true] {
        let rows = if prefix {
            (0..501).map(|id| replace(&actor(8, 0, "other_db", 8), &[("session_id", Val::Int(id + 10))])).collect()
        } else {
            vec![replace(&actor(8, 0, "shop", 7), &[("session_id", Val::Null)])]
        };
        let (mut source, _) = source(script(8, rows), &req, Some(1));
        let description = source.describe().await.unwrap();
        let native = description.observation.activity().unwrap();
        assert_eq!(native.coverage.complete_scope, !prefix);
        assert_eq!(native.coverage.state, if prefix { SourceState::Partial } else { SourceState::Empty });
        let records = drain_stream(source.as_mut(), TelemetryStream::ActivityObservations).await;
        assert_eq!(records.len(), if prefix { 500 } else { 0 });
        assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
    let (mut source, trace) = source(script(8, vec![actor(8, 0, "shop", 7)]), &req, Some(1));
    trace.pause_on_query(4);
    trace.unconfirmed_shutdown();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(10), source.describe()).await.is_err());
    assert_eq!(source.query_count(), 4);
    assert!(source.describe().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(source.query_count(), 4);
}

#[tokio::test]
async fn limited_visibility_retains_instance_rows_only_as_an_explicit_partial_population() {
    let req = instance_request(instance_resource());
    let mut replies = script(8, vec![actor(8, 0, "other_db", 8)]);
    replies[2] = Ok(vec![replace(&authority(8, FROM), &[("database_wide", Val::Int(0))])]);
    replies[6] = Ok(vec![replace(&authority(8, UNTIL), &[("database_wide", Val::Int(0))])]);
    let (mut source, _) = source(replies, &req, Some(1));
    let description = source.describe().await.unwrap();
    let frame = description.observation.activity().unwrap();
    assert!(description.has_qualified_instance_activity());
    assert_eq!(frame.coverage.state, SourceState::Partial);
    assert!(!frame.coverage.complete_scope);
    assert_eq!(frame.coverage.error_code, Some(ErrorCode::PermissionDenied));
    assert_eq!(frame.coverage.stopped, Some(CollectionStop::SourceUnavailable));
    assert_eq!(drain_stream(source.as_mut(), TelemetryStream::ActivityObservations).await.len(), 1);
    assert_eq!(source.query_count(), 7);
    assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn boxed_and_managed_instance_census_uses_the_same_known_native_profile_role_and_unfiltered_parameter() {
    let resource = instance_resource();
    for edition in INSTANCE_RESOURCE_EDITIONS {
        for writable in [true, false] {
            let req = instance_request(resource.clone());
            let mut replies = script(*edition, vec![actor(*edition, 0, "other_db", 8)]);
            if !writable {
                for index in [2, 3, 6] {
                    let Ok(rows) = &mut replies[index] else { unreachable!() };
                    for row in rows {
                        *row = replace(row, &[("updateability", Val::Text("READ_ONLY".into()))]);
                    }
                }
            }
            let (mut source, _) = source(replies, &req, Some(1));
            let description = source.describe().await.unwrap();
            assert!(description.has_qualified_instance_activity());
            assert_eq!(description.target, CollectionTarget::Shared(resource.clone()));
            assert!(description.target.database().is_none());
            assert_eq!(description.observation.activity().unwrap().database_writable, None);
            let rows = drain_stream(source.as_mut(), TelemetryStream::ActivityObservations).await;
            assert_eq!(rows.len(), 1);
            assert_eq!(source.finish().await.unwrap(), SourceCompletion::Verified);
            assert_eq!(source.query_count(), 7);
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }
}

#[tokio::test]
async fn unknown_azure_or_older_native_profile_never_becomes_an_instance_census_or_a_managed_default() {
    let req = instance_request(instance_resource());
    for (edition, major) in [(0, 16), (1, 16), (5, 16), (6, 16), (7, 16), (9, 16), (11, 16), (12, 16), (3, 10)] {
        let native = replace(&platform(edition), &[("major", Val::Text(major.to_string()))]);
        let mut replies = vec![Ok(vec![native])];
        if edition == 5 {
            replies.push(Ok(vec![authority(5, FROM)]));
        }
        let (mut source, _) = source(replies, &req, Some(1));
        assert!(source.describe().await.is_err(), "native{edition}/{major}");
        assert!(source.query_count() <= 2);
        let count = source.query_count();
        assert!(source.describe().await.is_err());
        assert!(source.finish().await.is_err());
        assert_eq!(source.query_count(), count);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn boxed_instance_keeps_exact_database_acquisition_witness_final_fences_and_stricter_caller() {
    for case in [
        "missing-file",
        "missing-recovery",
        "missing-role",
        "wrong-target",
        "changed-role",
        "changed-process",
        "changed-transport",
        "late-error",
        "caller7",
    ] {
        let mut resource = instance_resource();
        let mut req = instance_request(resource.clone());
        let mut replies = script(3, vec![actor(3, 0, "other_db", 8)]);
        match case {
            "missing-file" | "missing-recovery" | "missing-role" => {
                let field = match case {
                    "missing-file" => "database_file_guid",
                    "missing-recovery" => "recovery_fork_guid",
                    _ => "updateability",
                };
                replies[2] = Ok(vec![replace(&authority(3, FROM), &[(field, Val::Null)])]);
            }
            "wrong-target" => {
                resource.native.id = "other-native-instance".into();
                req.subject = CollectionSubject::Shared { resource };
            }
            "changed-role" => {
                replies[6] =
                    Ok(vec![replace(&authority(3, UNTIL), &[("updateability", Val::Text("READ_ONLY".into()))])])
            }
            "changed-process" => replies[5] = Ok(vec![instance_epoch(101)]),
            "late-error" => replies[6] = Err(ScriptError::Stopped(CollectionStop::CancellationUnconfirmed)),
            "caller7" => req.budget.max_queries = 7,
            _ => (),
        }
        let (mut source, _) = stream_source(
            StreamScript {
                replies,
                batches: vec![],
                pause_batches: false,
                unconfirmed_shutdown: case == "late-error",
                generation: Some(1),
                change_generation_at: (case == "changed-transport").then_some(4),
            },
            &req,
        );
        assert!(source.describe().await.is_err(), "{case}");
        let count = source.query_count();
        if case == "changed-transport" {
            assert_eq!(count, 4);
        }
        assert!(source.describe().await.is_err());
        assert!(source.finish().await.is_err());
        assert_eq!(source.query_count(), count);
        assert_eq!(
            source.close().await,
            if case == "late-error" { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent }
        );
    }
}
