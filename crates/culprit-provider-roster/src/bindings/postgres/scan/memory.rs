use super::*;
use culprit_core::SnapshotOptIn;
use culprit_model::{MeasurementScope, coverage::SourceState, error::ErrorCode};
use culprit_pgwire_host::NativeRead;
use culprit_postgres_knowledge::scan::SHARED_MEMORY_ALLOCATIONS as SOURCE_NAME;
use culprit_postgres_provider::native_test_support::scripted::{Reader, metadata_with, row};
use culprit_protocol::{CollectionBudget, SourceShutdown};
use inspection::collect_memory as collect_from;
use inspection::memory::{Access, MAX_ALLOCATIONS, access, read};

#[tokio::test]
async fn opt_in_spec_matches_shared_memory_scan_coverage() {
    let metadata = metadata_with("f", "2026-11-14T00:00:00Z");
    let mut reader = Reader {
        replies: [
            Ok(vec![metadata.clone()]),
            Ok(vec![row(&[("can_read", Some("t"))])]),
            Ok(vec![row(&[(
                "native_values",
                Some(r#"{"name":"Buffer Blocks","off":"8192","size":"42","allocated_size":"48"}"#),
            )])]),
            Ok(vec![metadata]),
        ]
        .into(),
        ..Default::default()
    };
    let (samples, coverage) = collect_from(&mut reader, "fixture.invalid", 5432).await;
    assert_eq!(samples.unwrap().len(), 1);
    assert!(reader.closed);
    let outcomes = coverage.outcomes();
    assert_eq!(
        outcomes.iter().map(|source| source.source.as_str()).collect::<Vec<_>>(),
        SnapshotOptIn::SharedResources.sources_of(&culprit_postgres_portable::ID)
    );
    assert_eq!(outcomes[0].state, SourceState::Collected);
}

#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn live_native_shared_allocations_exclude_backend_memory_and_keep_permission_failures_explicit() {
    use culprit_model::snapshot_options::SnapshotOptions;
    use culprit_pgwire_host::read::ReadSession;
    use culprit_protocol::connection::ConnectionSpec;
    let specification = ConnectionSpec {
        engine: Some(culprit_postgres_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(std::env::var("CULPRIT_PREVIEW_PG_PORT").unwrap().parse().unwrap()),
        database: Some(std::env::var("CULPRIT_PREVIEW_PG_DATABASE").unwrap()),
        user: Some("postgres".into()),
        password: Some(std::env::var("CULPRIT_PREVIEW_PG_PASSWORD").unwrap().into()),
        options: [("sslmode".into(), "disable".into())].into(),
        ..Default::default()
    };
    assert!(matches!(specification.database.as_deref(), Some("culprit_smoke" | "culprit_timescale")));
    let provider = PostgresProvider::new(&specification).unwrap();
    let mut reader = ReadSession::new(inspection::held_connector(&provider).clone(), CollectionBudget::default());
    let metadata = inspection::metadata::read(&mut reader, "127.0.0.1", specification.port.unwrap()).await.unwrap();
    let result = read(&mut reader, metadata.version, &metadata.started_at, MAX_ALLOCATIONS).await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let samples = result.unwrap();
    assert!(!samples.is_empty());
    assert!(samples.iter().any(|sample| sample.properties.get("name").is_some_and(|name| name == "Buffer Blocks")));
    assert!(samples.iter().all(|sample| sample.scope == MeasurementScope::Server));
    let admin = inspection::held_connector(&provider).connect_unconfigured().await.unwrap().into_fixture_client();
    let count_query = "SELECT coalesce(sum(calls),0)::bigint FROM public.pg_stat_statements WHERE query LIKE '%FROM pg_catalog.pg_shmem_allocations m%' AND query NOT LIKE '%pg_stat_statements%'";
    let before = admin.query_one(count_query, &[]).await.unwrap().get::<_, i64>(0);
    let options = SnapshotOptions { plans: 0, ..Default::default() };
    let default = provider
        .acquire("memory-default", &options)
        .await
        .and_then(|read| crate::postgres::snapshot::bind(read, &options))
        .and_then(|input| input.compose(provider.engine(), &inspection::roster()))
        .unwrap();
    let after = admin.query_one(count_query, &[]).await.unwrap().get::<_, i64>(0);
    assert_eq!(before, after, "default scans must not send the unqualified shared-memory query");
    assert!(default.pressure.as_ref().is_none_or(|pressure| pressure.native.resource_counters.is_none()));
    let skipped = default.sources.iter().find(|source| source.source == SOURCE_NAME).unwrap();
    assert_eq!(skipped.state, culprit_model::SourceState::NotApplicable);
    let options = SnapshotOptions { plans: 0, collect_shared_resources: true, ..Default::default() };
    let scan = provider
        .acquire("memory-opt-in", &options)
        .await
        .and_then(|read| crate::postgres::snapshot::bind(read, &options))
        .and_then(|input| input.compose(provider.engine(), &inspection::roster()))
        .unwrap();
    let projected = scan.pressure.as_ref().unwrap().native.resource_counters.as_ref().unwrap();
    assert!(!projected.is_empty());
    assert!(projected.iter().all(|sample| sample.scope == MeasurementScope::Server));
    assert_eq!(
        scan.sources.iter().find(|source| source.source == SOURCE_NAME).unwrap().state,
        culprit_model::SourceState::Collected
    );
    let mut limited = specification;
    limited.user = Some(std::env::var("CULPRIT_SMOKE_LIMITED_USER").unwrap());
    limited.password = Some(std::env::var("CULPRIT_SMOKE_LIMITED_PASSWORD").unwrap().into());
    let limited = PostgresProvider::new(&limited).unwrap();
    let mut reader = ReadSession::new(inspection::held_connector(&limited).clone(), CollectionBudget::default());
    let result = read(&mut reader, metadata.version, &metadata.started_at, MAX_ALLOCATIONS).await;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(result.unwrap_err().code, ErrorCode::PermissionDenied);
    let scan = limited
        .acquire("memory-restricted", &options)
        .await
        .and_then(|read| crate::postgres::snapshot::bind(read, &options))
        .and_then(|input| input.compose(limited.engine(), &inspection::roster()))
        .unwrap();
    assert!(scan.pressure.as_ref().is_none_or(|pressure| pressure.native.resource_counters.is_none()));
    assert_eq!(
        scan.sources.iter().find(|source| source.source == SOURCE_NAME).unwrap().state,
        culprit_model::SourceState::Unavailable
    );
    assert_eq!(std::env::var("CULPRIT_SMOKE_LIMITED_USER").unwrap(), "smoke_reader");
    admin.batch_execute("ALTER ROLE smoke_reader NOINHERIT; GRANT pg_read_all_stats TO smoke_reader").await.unwrap();
    let mut reader = ReadSession::new(inspection::held_connector(&limited).clone(), CollectionBudget::default());
    let metadata =
        inspection::metadata::read(&mut reader, "127.0.0.1", inspection::held_connector(&limited).port).await.unwrap();
    let access = access(&mut reader, metadata.version).await.unwrap();
    let shutdown = reader.close().await;
    admin.batch_execute("REVOKE pg_read_all_stats FROM smoke_reader; ALTER ROLE smoke_reader INHERIT").await.unwrap();
    assert!(
        !metadata.full_visibility,
        "membership without effective privileges cannot establish full native visibility"
    );
    assert!(access == Access::Restricted);
    assert_eq!(shutdown, SourceShutdown::Quiescent);

    // Before 15, `pg_read_all_stats` isn't enough. These two are on every version.
    let grants =
        ["SELECT ON pg_catalog.pg_shmem_allocations", "EXECUTE ON FUNCTION pg_catalog.pg_get_shmem_allocations()"];
    let change = |verb: &str, word: &str| grants.map(|grant| format!("{verb} {grant} {word} smoke_reader")).join("; ");
    admin.batch_execute(&change("GRANT", "TO")).await.unwrap();
    let mut reader = ReadSession::new(inspection::held_connector(&limited).clone(), CollectionBudget::default());
    let allowed = inspection::memory::access(&mut reader, metadata.version).await;
    let rows = read(&mut reader, metadata.version, &metadata.started_at, MAX_ALLOCATIONS).await;
    let shutdown = reader.close().await;
    admin.batch_execute(&change("REVOKE", "FROM")).await.unwrap();
    assert!(allowed.unwrap() == Access::Available && !rows.unwrap().is_empty());
    assert_eq!(shutdown, SourceShutdown::Quiescent);
}
