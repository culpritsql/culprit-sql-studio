//! Opt-in YSQL wire execution test against `dev/yugabyte`'s disposable loopback database.
use crate::YugabyteProvider;
use culprit_core::engine_ids;
use culprit_core::{ConnectionSpec, ExplainMode, Provider};
use culprit_pgwire::rows::tagged;
use culprit_pgwire_host::{INTERACTIVE, query_one};

#[tokio::test]
#[ignore = "requires dev/yugabyte and CULPRIT_YSQL_TEST_PORT"]
async fn live_ysql_execution_retains_native_metrics_notices_and_transaction_boundaries() {
    let roster = culprit_portable_roster::builtin_subset(&[engine_ids::YUGABYTE]).unwrap();
    let port = std::env::var("CULPRIT_YSQL_TEST_PORT").expect("set CULPRIT_YSQL_TEST_PORT").parse().unwrap();
    let mut spec = ConnectionSpec {
        engine: Some(engine_ids::YUGABYTE),
        host: "127.0.0.1".into(),
        port: Some(port),
        database: Some("culprit_yugabyte".into()),
        user: Some("yugabyte".into()),
        environment: culprit_core::Environment::Local,
        ..Default::default()
    };
    spec.options.insert("sslmode".into(), "disable".into());
    let session = {
        let owner = roster.require(&engine_ids::YUGABYTE).unwrap();
        crate::wire::connector(culprit_core::ResolvedConnection::open(&spec, owner).unwrap())
    }
    .unwrap()
    .connect_observed(INTERACTIVE)
    .await
    .unwrap();
    let before = session.notices();
    session
        .fixture_client()
        .batch_execute(&tagged("DO $$ BEGIN RAISE WARNING 'Culprit partial-source test'; END $$"))
        .await
        .unwrap();
    assert_eq!(session.notices() - before, 1, "server warnings must not disappear behind a successful response");

    let provider = YugabyteProvider::new(&spec).unwrap();
    session
        .fixture_client()
        .simple_query("SELECT name FROM public.customers WHERE id = 42 ORDER BY name /* ysql_native_test */")
        .await
        .unwrap();
    let recorded = query_one(
        session.fixture_client(),
        "SELECT queryid::text AS id FROM pg_stat_statements WHERE query LIKE '%ysql_native_test%'
         AND userid = (SELECT oid FROM pg_roles WHERE rolname = current_user) LIMIT 1",
    )
    .await
    .unwrap()
    .unwrap();
    let id = recorded.text("id").unwrap();
    let statement = culprit_core::RecordedStatement::new(
        "SELECT name FROM public.customers WHERE id = $1 ORDER BY name",
        &id,
        None,
    );
    let own = provider.recorded_local_text(statement).await.unwrap();
    assert!(own.contains("ysql_native_test"));
    assert_eq!(
        provider.explain_ysql(&own, ExplainMode::Estimated).await.unwrap().kind,
        culprit_core::PlanKind::Generic
    );
    let rows = provider.run("SELECT n FROM generate_series(1, 20) n", 3).await.unwrap();
    assert_eq!(rows.rows.len(), 3);
    assert!(rows.truncated);
    assert!(
        provider.execute("SELECT 100 / (20 - n) FROM generate_series(1, 20) n", 3).await.is_err(),
        "a late error after the display budget is still an error"
    );
    let old = provider.run("SELECT total FROM public.orders WHERE id = 42", 1).await.unwrap();
    let measured = provider
        .explain_ysql("UPDATE public.orders SET total = total + 1 WHERE id = 42", ExplainMode::Analyze)
        .await
        .unwrap();
    assert_eq!(measured.kind, culprit_core::PlanKind::Actual);
    assert_eq!(
        provider.run("SELECT total FROM public.orders WHERE id = 42", 1).await.unwrap().rows,
        old.rows,
        "measured writes must roll back"
    );
    let plan = provider
        .explain_ysql("SELECT * FROM public.orders WHERE customer_id = 42 LIMIT 10", ExplainMode::Analyze)
        .await
        .unwrap();
    assert!(
        plan.raw.as_deref().unwrap().contains("Storage Table Rows Scanned"),
        "measured YSQL plans need DocDB DIST metrics"
    );
    assert!(
        plan.nodes().iter().all(|n| n.table_rows.is_none()),
        "YSQL must not receive heap-based row-count enrichment"
    );
}
