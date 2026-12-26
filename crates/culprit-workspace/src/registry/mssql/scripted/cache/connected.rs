use super::*;
use CacheRead::{Definitions as CachedDefinitions, RetainedPlans, Runtime as CachedRuntime};
use culprit_core::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionBudget, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream};
#[derive(Clone, Copy)]
enum Owner {
    Stable,
    Restarted,
    Hidden,
}

fn authority(edition: i64, writable: Option<bool>) -> NativeRow {
    replace(
        &database_context(edition),
        &[
            ("selected_database_id", Val::Int(5)),
            ("catalog_database_id", Val::Int(5)),
            (
                "updateability",
                writable
                    .map(|value| Val::Text(if value { "READ_WRITE" } else { "READ_ONLY" }.into()))
                    .unwrap_or(Val::Null),
            ),
        ],
    )
}

fn native_row(read: CacheRead) -> NativeRow {
    native::frame(read, Some(false))
}

fn source(
    recipe: CacheRead,
    edition: i64,
    owner: Owner,
    before: NativeRow,
    after: NativeRow,
    row: NativeRow,
) -> (Source, Arc<ReadTrace>) {
    let metadata = replace(
        &instance_metadata(),
        &[
            ("edition", Val::Int(edition)),
            ("major", Val::Text(culprit_mssql::row::integer(&before, "major").unwrap().to_string())),
        ],
    );
    let epoch = || match owner {
        Owner::Hidden => Err(scripted::refusal(culprit_model::error::ErrorCode::PermissionDenied, 300)),
        _ => Ok(vec![instance_epoch(100)]),
    };
    let mut replies = vec![Ok(vec![metadata.clone()])];
    if edition != 5 {
        replies.push(epoch());
    }
    replies.push(Ok(vec![before]));
    replies.push(Ok(vec![if edition == 5 { native::pressure() } else { instance_pressure() }]));
    match cache_dataset(recipe) {
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)) => {
            replies.push(Ok(native::spill_columns()))
        }
        SnapshotDataset::RetainedPlans => {
            replies.push(Ok(vec![native::feature(1, 1)]));
            replies.push(Ok(vec![NativeRow::of(&[("value", Val::Int(1))])]));
        }
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)) => {
            replies.push(Ok(native::ranking(&native_row(recipe))));
        }
        _ => panic!("only the three local cache recipes"),
    }
    replies.push(Ok(vec![if edition == 5 { native::pressure() } else { instance_pressure() }]));
    if recipe == RetainedPlans {
        replies.push(Ok(vec![native::binding_row(native_row(recipe))]));
    }
    if edition != 5 {
        let after_metadata = match owner {
            Owner::Restarted => replace(&metadata, &[("process_id", Val::Int(43))]),
            _ => metadata,
        };
        replies.push(Ok(vec![after_metadata]));
        replies.push(epoch());
    }
    replies.push(Ok(vec![after]));
    let script = StreamScript {
        replies,
        batches: vec![Ok(ReadBatch { rows: vec![row], complete: true })],
        ..Default::default()
    };
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(cache_dataset(recipe)),
        budget: bounded_budget(&CollectionBudget::default()),
    };
    bind(recipe, &request, script)
}

async fn completes(recipe: CacheRead, edition: i64, writable: bool) {
    let native = authority(edition, Some(writable));
    let (mut source, trace) =
        source(recipe, edition, Owner::Stable, native.clone(), native, native::frame(recipe, Some(writable)));
    assert_eq!(source.query_count(), 0);
    let initial = source.describe().await.unwrap();
    assert_eq!(initial.target.database().unwrap().incarnation.is_some(), edition == 5);
    assert!(matches!(initial.partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) }));
    assert!(initial.partition.is_qualified());
    let CollectionRead::Page { records, next_cursor } =
        source.read_page(cache_dataset(recipe).stream(), None).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(records.len(), 1);
    assert!(next_cursor.is_none());
    let completed = initial.completed(source.finish().await.unwrap()).unwrap().unwrap();
    assert!(completed.observation.snapshot().unwrap().sources[0].complete_scope);
    let role = completed.observation.local_resource_writable().map(|(_, writable)| writable);
    assert_eq!(role, (recipe == CachedRuntime).then_some(writable), "a question can begin with the counters");
    let expected = match (edition == 5, cache_dataset(recipe)) {
        (false, SnapshotDataset::RetainedPlans) => 12,
        (false, _) => 10,
        (true, SnapshotDataset::RetainedPlans) => 9,
        (true, _) => 7,
    };
    assert_eq!(source.query_count(), expected, "same native source roster for either observed role");
    assert_eq!(trace.stream_count(), 1);
    let calls = &trace.calls();
    let of_this_database = calls.iter().filter(|call| call.sql.contains(native::DATABASE_PREDICATE)).count();
    assert_eq!(of_this_database, 1, "one way through the cache chooses its statements");
    if edition != 5 {
        assert!(calls.iter().all(|call| !call.sql.contains("sys.dm_user_db_resource_governance")));
    }
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn all_three_cache_recipes_admit_known_readable_and_writable_original_native_members() {
    for edition in [2, 3, 4, 5, 8] {
        for writable in [true, false] {
            completes(CachedRuntime, edition, writable).await;
            completes(CachedDefinitions, edition, writable).await;
            completes(RetainedPlans, edition, writable).await;
        }
    }
}

async fn refuses_unknown_owner(recipe: CacheRead, edition: i64, owner: Owner, native: NativeRow) {
    let (mut source, trace) = source(recipe, edition, owner, native.clone(), native, native_row(recipe));
    assert!(source.describe().await.is_err());
    assert_eq!(source.query_count(), if edition == 5 { 2 } else { 3 });
    assert_eq!(trace.stream_count(), 0);
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unknown_updateability_member_or_native_process_cannot_authorize_a_readable_cache_stream() {
    for edition in [3, 5, 8] {
        for field in ["updateability", if edition == 5 { "replica_id" } else { "database_file_guid" }] {
            let native = replace(&authority(edition, Some(false)), &[(field, Val::Null)]);
            refuses_unknown_owner(CachedRuntime, edition, Owner::Stable, native.clone()).await;
            refuses_unknown_owner(CachedDefinitions, edition, Owner::Stable, native.clone()).await;
            refuses_unknown_owner(RetainedPlans, edition, Owner::Stable, native).await;
        }
    }
    for recipe in [
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)),
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)),
        SnapshotDataset::RetainedPlans,
    ] {
        let native = authority(3, Some(false));
        match recipe {
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)) => {
                refuses_unknown_owner(CachedRuntime, 3, Owner::Hidden, native).await
            }
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)) => {
                refuses_unknown_owner(CachedDefinitions, 3, Owner::Hidden, native).await
            }
            _ => refuses_unknown_owner(RetainedPlans, 3, Owner::Hidden, native).await,
        }
    }
}

async fn refuses_changed_owner(recipe: CacheRead, owner: Owner, before: NativeRow, after: NativeRow) {
    let (mut source, trace) = source(recipe, 3, owner, before, after, native_row(recipe));
    source.describe().await.unwrap();
    source.read_page(cache_dataset(recipe).stream(), None).await.unwrap();
    assert!(matches!(source.finish().await.unwrap(), SourceCompletion::Changed));
    assert_eq!(trace.stream_count(), 1);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn changed_role_database_recovery_or_process_withdraws_drained_cache_completion() {
    let before = authority(3, Some(false));
    for (owner, after) in [
        (Owner::Restarted, before.clone()),
        (Owner::Stable, authority(3, Some(true))),
        (Owner::Stable, replace(&before, &[("recovery_fork_guid", Val::Text("other-fork".into()))])),
        (Owner::Stable, replace(&before, &[("database_file_guid", Val::Null)])),
        (Owner::Stable, replace(&before, &[("updateability", Val::Null)])),
    ] {
        refuses_changed_owner(CachedRuntime, owner, before.clone(), after.clone()).await;
        refuses_changed_owner(CachedDefinitions, owner, before.clone(), after.clone()).await;
        refuses_changed_owner(RetainedPlans, owner, before.clone(), after).await;
    }
}

async fn refuses_row(recipe: CacheRead, row: NativeRow) {
    let native = authority(3, Some(false));
    let (mut source, _) = source(recipe, 3, Owner::Stable, native.clone(), native, row);
    source.describe().await.unwrap();
    assert!(source.read_page(cache_dataset(recipe).stream(), None).await.is_err());
    let calls = source.query_count();
    assert!(source.finish().await.is_err());
    assert_eq!(source.query_count(), calls, "unowned native rows cannot trigger a binding or final authority read");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

async fn refuses_foreign_row(recipe: CacheRead, value: Val) {
    refuses_row(recipe, replace(&native_row(recipe), &[("database_id", value)])).await;
}

async fn refuses_frame_role(recipe: CacheRead, value: Option<Val>) {
    let row = match value {
        Some(value) => replace(&native_row(recipe), &[("updateability", value)]),
        None => native::frame(recipe, None),
    };
    // Initial and final authority are READ_ONLY; a different/unknown/missing frame cannot be repaired by A/A.
    refuses_row(recipe, row).await;
}

#[tokio::test]
async fn an_a_b_a_role_change_or_unavailable_native_frame_cannot_publish_any_cache_family() {
    for role in [Some(Val::Text("READ_WRITE".into())), Some(Val::Null), Some(Val::Text("unknown".into())), None] {
        refuses_frame_role(CachedRuntime, role.clone()).await;
        refuses_frame_role(CachedDefinitions, role.clone()).await;
        refuses_frame_role(RetainedPlans, role).await;
    }
}

#[tokio::test]
async fn every_cache_row_requires_the_original_native_database_id_before_proof_or_publication() {
    for database in [Val::Int(1), Val::Int(7), Val::Null, Val::Int(-1)] {
        refuses_foreign_row(CachedRuntime, database.clone()).await;
        refuses_foreign_row(CachedDefinitions, database.clone()).await;
        refuses_foreign_row(RetainedPlans, database).await;
    }
}

#[tokio::test]
async fn cached_definition_json_prerequisite_is_independent_of_runtime_and_retained_feature_layout() {
    let native = replace(&authority(3, Some(false)), &[("major", Val::Int(12))]);
    let (mut definitions, trace) =
        source(CachedDefinitions, 3, Owner::Stable, native.clone(), native, native_row(CachedDefinitions));
    assert_eq!(definitions.describe().await.unwrap_err().code, culprit_model::error::ErrorCode::Unsupported);
    assert_eq!(definitions.query_count(), 3);
    assert_eq!(trace.stream_count(), 0);
    assert_eq!(definitions.close().await, SourceShutdown::Quiescent);
    for edition in [5, 8] {
        assert!(culprit_mssql::platform::supports_current_type_schema(edition, 12));
    }
    assert!(!culprit_mssql::platform::supports_current_type_schema(3, 12));
    let native = replace(&authority(3, Some(false)), &[("major", Val::Int(12))]);
    let (mut runtime, trace) =
        source(CachedRuntime, 3, Owner::Stable, native.clone(), native, native_row(CachedRuntime));
    let initial = runtime.describe().await.unwrap();
    runtime.read_page(TelemetryStream::OperationalSamples, None).await.unwrap();
    assert!(initial.completed(runtime.finish().await.unwrap()).unwrap().is_some());
    assert!(trace.calls().iter().all(|call| !call.sql.contains("FOR JSON")));
    assert_eq!(runtime.close().await, SourceShutdown::Quiescent);
}

async fn refuses_regressed_clock(recipe: CacheRead) {
    let before = authority(3, Some(false));
    let after = replace(&before, &[("observed_at", Val::Text("2019-12-31T23:59:59Z".into()))]);
    let (mut source, _) = source(recipe, 3, Owner::Stable, before, after, native_row(recipe));
    source.describe().await.unwrap();
    source.read_page(cache_dataset(recipe).stream(), None).await.unwrap();
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn native_clock_regression_cannot_certify_any_drained_cache_family() {
    refuses_regressed_clock(CachedRuntime).await;
    refuses_regressed_clock(CachedDefinitions).await;
    refuses_regressed_clock(RetainedPlans).await;
}

#[tokio::test]
async fn unsupported_native_platform_still_refuses_before_cache_work() {
    for edition in [6, 9, 99] {
        let native = authority(edition, Some(false));
        let (mut source, trace) =
            source(RetainedPlans, edition, Owner::Stable, native.clone(), native, native_row(RetainedPlans));
        assert_eq!(source.describe().await.unwrap_err().code, culprit_model::error::ErrorCode::Unsupported);
        assert_eq!(source.query_count(), 1);
        assert_eq!(trace.stream_count(), 0);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[test]
fn retained_source_budget_is_bounded_and_preserves_stricter_caller_limits() {
    let ceiling = bounded_budget(&CollectionBudget::upper_limits());
    ceiling.validate().unwrap();
    assert_eq!((ceiling.page_rows, ceiling.max_snapshot_rows, ceiling.max_queries), (64, 64, 13));
    assert_eq!((ceiling.statement_timeout_ms, ceiling.total_timeout_ms), (1_000, 5_000));
    let strict = CollectionBudget {
        page_rows: 1,
        max_snapshot_rows: 1,
        max_queries: 1,
        statement_timeout_ms: 100,
        total_timeout_ms: 100,
        ..CollectionBudget::default()
    };
    let bounded = bounded_budget(&strict);
    assert_eq!((bounded.page_rows, bounded.max_snapshot_rows, bounded.max_queries), (1, 1, 1));
    assert_eq!((bounded.statement_timeout_ms, bounded.total_timeout_ms), (100, 100));
}
