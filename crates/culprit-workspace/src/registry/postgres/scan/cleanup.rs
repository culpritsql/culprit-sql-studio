use super::*;
use culprit_model::plan::PayloadUnavailable;
use culprit_model::resources::TransactionActivity;
use culprit_pgwire_host::{BorrowedQuery, NativeRead, QueryRead};
use culprit_postgres_knowledge::retention::read::{Kind, acquire};
use culprit_postgres_knowledge::retention::{CleanupHorizon, MAX_RETENTION_HOLDERS, RetentionQueryRelationship};
use culprit_protocol::{CollectionBudget, SourceShutdown};
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn live_native_cleanup_preserves_lifecycles_and_effective_permissions() {
    use culprit_model::snapshot_options::SnapshotOptions;
    use culprit_pgwire_host::connect::{COLLECTOR, INTERACTIVE};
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
    let holder = inspection::held_connector(&provider).connect_unsettled_for_test(INTERACTIVE).await.unwrap();
    holder
        .batch_execute(&culprit_pgwire::rows::tagged(
            "BEGIN ISOLATION LEVEL REPEATABLE READ; SELECT oid FROM pg_catalog.pg_class LIMIT 1",
        ))
        .await
        .unwrap();
    let pid = culprit_pgwire_host::rows::query_one(&holder, "SELECT pg_backend_pid()::text AS pid")
        .await
        .unwrap()
        .unwrap()
        .string("pid");
    let mut reader = culprit_pgwire_host::read::ReadSession::new(
        inspection::held_connector(&provider).clone(),
        CollectionBudget::default(),
    );
    let held = &mut reader;
    let result =
        acquire(Kind::Session, 180_000, MAX_RETENTION_HOLDERS, |sql, cap| async move { held.query(&sql, cap).await })
            .await;
    let shutdown = reader.close().await;
    let options = SnapshotOptions { plans: 0, ..Default::default() };
    let scan = provider
        .acquire("retention-fixture", &options)
        .await
        .and_then(|read| culprit_core::SnapshotAcquisition::from_postgres(read, &options))
        .and_then(|input| input.compose(provider.engine(), &inspection::roster()));
    holder.batch_execute(&culprit_pgwire::rows::tagged("ROLLBACK")).await.unwrap();
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    let reading = result.unwrap();
    assert!(!reading.truncated);
    let held = reading.holders.iter().find(|held| held.name == pid).unwrap();
    assert_eq!(held.activity, TransactionActivity::IdleInTransaction);
    assert!(held.session.is_some());
    assert!(held.transaction.as_ref().unwrap().started_at.is_some());
    assert_eq!(held.query.as_ref().unwrap().relationship, RetentionQueryRelationship::PreviousStatement);
    assert_eq!(held.code_ownership, PayloadUnavailable::NotCollected);
    let scan = scan.unwrap();
    let retention = scan.pressure.as_ref().unwrap().native.retention.as_ref().unwrap();
    assert!(retention.is_horizon_complete(CleanupHorizon::Data));
    let projected = retention.holders.iter().find(|row| row.name == pid).unwrap();
    assert_eq!(held.session, projected.session);
    assert_eq!(held.transaction, projected.transaction);
    assert!(retention.holders.iter().all(|row| row.is_valid()));

    let admin = inspection::held_connector(&provider).connect_unconfigured().await.unwrap().into_fixture_client();
    assert_eq!(std::env::var("CULPRIT_SMOKE_LIMITED_USER").unwrap(), "smoke_reader");
    admin.batch_execute("ALTER ROLE smoke_reader NOINHERIT; GRANT pg_read_all_stats TO smoke_reader").await.unwrap();
    let mut limited = specification;
    limited.user = Some("smoke_reader".into());
    limited.password = Some(std::env::var("CULPRIT_SMOKE_LIMITED_PASSWORD").unwrap().into());
    let limited = PostgresProvider::new(&limited).unwrap();
    let client = inspection::held_connector(&limited).connect_unsettled_for_test(COLLECTOR).await.unwrap();
    let mut reader = BorrowedQuery(&client);
    let probe = inspection::probe(&mut reader, "127.0.0.1", inspection::owner()).await;
    let pressure = match &probe {
        Ok(probe) => Some(
            inspection::collect_pressure(
                &mut reader,
                probe,
                culprit_model::DatabaseIdentity::server(
                    culprit_postgres_portable::ID,
                    &probe.database,
                    &inspection::held_connector(&limited).host,
                    inspection::held_connector(&limited).port,
                    None,
                ),
            )
            .await,
        ),
        Err(_) => None,
    };
    admin.batch_execute("REVOKE pg_read_all_stats FROM smoke_reader; ALTER ROLE smoke_reader INHERIT").await.unwrap();
    assert!(!probe.unwrap().privileged, "NOINHERIT membership cannot establish effective source visibility");
    let (pressure, _) = pressure.unwrap();
    let retention = pressure.native.retention.unwrap();
    assert!(retention.is_valid());
    assert!(!retention.is_horizon_complete(CleanupHorizon::Data));
    assert!(retention.holders.is_empty());
    assert!(retention.sources.iter().all(|source| source.state == culprit_model::SourceState::Unavailable));
}
