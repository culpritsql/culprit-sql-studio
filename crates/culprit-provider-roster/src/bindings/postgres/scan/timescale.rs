use super::*;
use culprit_postgres_host::native::sources;
#[tokio::test]
#[ignore = "requires dev/timescale and CULPRIT_TIMESCALE_TEST_PORT"]
async fn live_disappeared_relations_leave_measurements_unknown_and_collection_succeeds() {
    let roster = inspection::roster();
    use culprit_model::snapshot_options::SnapshotOptions;
    use culprit_protocol::connection::ConnectionSpec;
    let spec = ConnectionSpec {
        engine: Some(culprit_postgres_portable::ID),
        host: "127.0.0.1".into(),
        port: Some(std::env::var("CULPRIT_TIMESCALE_TEST_PORT").unwrap().parse().unwrap()),
        user: Some("postgres".into()),
        password: Some(std::env::var("CULPRIT_TIMESCALE_TEST_PASSWORD").unwrap_or_else(|_| "culprit".into()).into()),
        database: Some("culprit_timescale".into()),
        ..Default::default()
    };
    let provider = PostgresProvider::new(&spec).unwrap();
    let client = inspection::held_connector(&provider)
        .connect_unsettled_for_test(culprit_pgwire_host::connect::COLLECTOR)
        .await
        .unwrap();
    let probe = inspection::probe(
        &mut culprit_pgwire_host::BorrowedQuery(&client),
        &spec.host,
        inspection::held_connector(&provider).owner(),
    )
    .await
    .unwrap();
    let api = roster
        .require(&culprit_postgres_portable::ID)
        .unwrap()
        .spec()
        .dialect()
        .quote(probe.timescale_schema.as_deref().unwrap())
        .unwrap();
    let row = culprit_pgwire_host::rows::query_one(&client, &format!(
            "SELECT {api}.approximate_row_count(to_regclass('public.culprit_absent_relation')) AS rows,
                    {api}.hypertable_index_size(to_regclass('public.culprit_absent_relation')) AS bytes,
                    (SELECT count(*) FROM {api}.hypertable_detailed_size(to_regclass('public.culprit_absent_relation'))) AS roots,
                    (SELECT count(*) FROM {api}.chunks_detailed_size(to_regclass('public.culprit_absent_relation'))) AS chunks"
        )).await.unwrap().unwrap();
    assert!(row.number("rows").is_none() && row.number("bytes").is_none());
    assert_eq!(row.number("roots"), Some(0.0));
    assert_eq!(row.number("chunks"), Some(0.0));
    let snapshot = provider
        .acquire("timescale-collection-test", &SnapshotOptions::default())
        .await
        .and_then(|input| crate::postgres::snapshot::bind(input, &SnapshotOptions::default()))
        .and_then(|input| input.compose(provider.engine(), &inspection::roster()))
        .unwrap();
    assert!(
        snapshot.tables.iter().any(|t| t.own::<culprit_postgres_knowledge::timescale::HypertableStorage>().is_some())
    );
    for source in [sources::HYPERTABLES, sources::CHUNKS, sources::HYPERTABLE_INDEXES] {
        assert!(snapshot.source_problem(&[source.name]).is_none(), "{}", source.name);
    }
}
