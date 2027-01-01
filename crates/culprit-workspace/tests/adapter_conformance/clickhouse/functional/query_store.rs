//! The SQL half of the shared cases, the guide's example and the cost of a long window.
use super::*;
use crate::{
    adapter_conformance::interval_views::{COUNTS, LABEL, LISTED, UNIDENTIFIED_LABEL, assert_verdicts},
    capture_fixtures::{
        derived_diagnoses::labeled_diagnosis,
        interval_reads::{IntervalCase, IntervalRead, cases, requested, unidentified},
    },
};
use culprit_evidence::analytical::{
    query_helpers::{QueryHelperAssets, QueryHelperBinding, QueryHelperPolicy},
    read_store::AnalyticalReadStore,
};
use culprit_protocol::{PublishedResourceWindow, TelemetryStream};

async fn deliver(server: &Server, catalog: &SchemaCatalog, read: IntervalRead) -> CommittedRange {
    let recovery =
        Recovery::capture_as(server.client.destination(), catalog.digest(), read.source, read.records, read.capture);
    let scenario = Scenario::new(server, recovery).await;
    if read.published {
        scenario.complete().await;
    } else {
        scenario.dispatch().await;
    }
    if read.loses_a_row {
        server.execute(&format!(
            "ALTER TABLE CulpritQueryRuntimeV1 DELETE WHERE RangeId='{}' AND RowOrdinal=1 SETTINGS mutations_sync=2",
            scenario.range.manifest().range_id
        ));
    }
    scenario.range
}

/// Publish a diagnosis, because a query names a database by the label of one, and install the views.
async fn install(server: &Server, catalog: &SchemaCatalog, read: &IntervalRead, label: &str) -> QueryHelperAssets {
    let (source, output) = labeled_diagnosis(read.source.target.clone(), label);
    let mut capture = read.capture.clone();
    capture.observation_id.push_str("-diagnosis");
    let policy = QueryHelperPolicy {
        name: "Pilot".into(),
        analyzer: output.description.analyzer.clone(),
        rules_version: output.description.rules_version.clone(),
        history_from: "2019-01-01T00:00:00Z".into(),
        regression_checks: culprit_core::analysis::regression_checks(),
    };
    let records = output.into_records().collect();
    let recovery = Recovery::capture_as(server.client.destination(), catalog.digest(), source, records, capture);
    let scenario = Scenario::new(server, recovery).await;
    scenario.complete().await;
    let range = &scenario.range;
    let binding = QueryHelperBinding::new(policy, &range.manifest().contract, range.store_id()).unwrap();
    let assets = culprit_store_clickhouse::query_assets::configured(binding).unwrap();
    for command in &assets.commands {
        server.execute(command);
    }
    assets
}

async fn both_databases(server: &Server, catalog: &SchemaCatalog) -> QueryHelperAssets {
    let (identified, other) = (cases(), unidentified());
    install(server, catalog, &other.reads[0], UNIDENTIFIED_LABEL).await;
    let assets = install(server, catalog, &identified[0].reads[0], LABEL).await;
    for read in identified.into_iter().chain([other]).flat_map(|case| case.reads) {
        deliver(server, catalog, read).await;
    }
    assets
}

fn parameters(label: &str, window: &PublishedResourceWindow) -> BTreeMap<String, String> {
    let time = |value: &str| value.trim_end_matches('Z').replace('T', " ");
    BTreeMap::from([
        ("resource".into(), label.into()),
        ("window_from".into(), time(&window.from)),
        ("window_until".into(), time(&window.until)),
    ])
}

fn example<'a>(assets: &'a QueryHelperAssets, name: &str) -> &'a str {
    &assets.examples.iter().find(|example| example.name == name).unwrap().query
}

async fn assert_cases(server: &Server, assets: &QueryHelperAssets, label: &str, cases: &[IntervalCase]) {
    let window = parameters(label, &requested());
    let listed = format!("SELECT {} FROM ({})", LISTED.join(","), example(assets, "query-store-interval-window"));
    let columns = LISTED.into_iter().zip(["String", "String", "Bool", "Bool", "UInt64"]).collect::<Vec<_>>();
    let listed = server.values(listed, window.clone(), &columns).await;
    let totals = async |name: &str, value: &str| {
        let rows = example(assets, name);
        let query =
            format!("SELECT assumeNotNull(IntervalId) AS Id,toString({value}) AS Total FROM ({rows}) GROUP BY Id");
        server.values(query, window.clone(), &[("Id", "String"), ("Total", "String")]).await
    };
    let executions = totals("query-store-runtime-window", "sum(Executions)").await;
    let waits = totals("query-store-wait-window", "count()").await;
    assert_verdicts(cases, &listed, &executions, &waits);
}

#[tokio::test]
#[ignore = "requires the owned ClickHouse container from dev/smoke-clickhouse.py"]
async fn the_views_count_the_same_read_of_an_interval_as_the_reader() {
    let server = Server::new();
    server.deploy();
    let assets = both_databases(&server, &SchemaCatalog::new().unwrap()).await;
    assert_cases(&server, &assets, LABEL, &cases()).await;
    assert_cases(&server, &assets, UNIDENTIFIED_LABEL, &[unidentified()]).await;
    assert_cases(&server, &assets, "Unknown label", &[]).await;
}

#[tokio::test]
#[ignore = "requires the owned ClickHouse container from dev/smoke-clickhouse.py"]
async fn the_guides_example_prints_the_total_with_what_it_leaves_out() {
    let server = Server::new();
    server.deploy();
    let assets = both_databases(&server, &SchemaCatalog::new().unwrap()).await;
    let query = format!(
        "SELECT toString(Executions) AS Total,{} FROM ({})",
        COUNTS.join(","),
        example(&assets, "query-store-executions")
    );
    let columns = [("Total", "Nullable(String)")].into_iter().chain(COUNTS.map(|name| (name, "UInt64")));
    let columns = columns.collect::<Vec<_>>();
    let answer = server.values(query.clone(), parameters(LABEL, &requested()), &columns).await;
    assert_eq!(answer, [[json!("800"), json!(5), json!(1), json!(3), json!(1), json!(0)]]);
    let answer = server.values(query.clone(), parameters(UNIDENTIFIED_LABEL, &requested()), &columns).await;
    assert_eq!(answer, [[Value::Null, json!(0), json!(0), json!(0), json!(0), json!(1)]], "no total isn't zero");

    let listed = example(&assets, "query-store-interval-window");
    let read = format!("SELECT assumeNotNull(min(RangeId)) AS Read FROM ({listed}) WHERE RuntimeIncluded");
    let read = server.values(read, parameters(LABEL, &requested()), &[("Read", "String")]).await;
    let row =
        format!("FROM CulpritQueryRuntimeV1 WHERE RangeId='{}' AND RowOrdinal=1 LIMIT 1", read[0][0].as_str().unwrap());
    for (written, counted, missing, why) in [
        ("*", 5, 1, "the same row twice is one row"),
        ("* REPLACE('another' AS NativeRowId)", 4, 2, "nobody knows which of two rows with one number is right"),
    ] {
        server.execute(&format!("INSERT INTO CulpritQueryRuntimeV1 SELECT {written} {row}"));
        let answer = server.values(query.clone(), parameters(LABEL, &requested()), &columns).await;
        assert_eq!(answer[0][1..3], [json!(counted), json!(missing)], "{why}");
    }
}

/// The answers of an archive window say how much collected history they lack.
#[tokio::test]
#[ignore = "requires the owned ClickHouse container from dev/smoke-clickhouse.py"]
async fn history_that_no_published_analysis_covers_is_counted_once_per_interval() {
    use culprit_evidence::analytical::evidence::*;
    let server = Server::new();
    server.deploy();
    let catalog = SchemaCatalog::new().unwrap();
    let cases = cases();
    let covered = cases[1].reads[0].capture.observation_id.clone();
    let route = cases[0].reads[0].source.target.database().unwrap();
    let database = culprit_protocol::IncidentDatabaseSelector::from_route(route).unwrap();
    let (source, output) = labeled_diagnosis(cases[0].reads[0].source.target.clone(), LABEL);
    let input = output.description.inputs[0].capture.capture.observation_id.clone();
    let records = output.into_records().collect();
    let mut capture = cases[0].reads[0].capture.clone();
    capture.observation_id.push_str("-diagnosis");
    let recovery = Recovery::capture_as(server.client.destination(), catalog.digest(), source, records, capture);
    let diagnosis = Scenario::new(&server, recovery).await;
    diagnosis.complete().await;
    for read in polls_and_catalogs(&cases[0].reads[0].source.target) {
        deliver(&server, &catalog, read).await;
    }
    for read in cases.into_iter().flat_map(|case| case.reads) {
        deliver(&server, &catalog, read).await;
    }
    let range = &diagnosis.range;
    let reader = culprit_store_clickhouse::evidence::new(
        server.client.clone(),
        Arc::new(culprit_evidence::analytical::indexes::ProjectionIndexes::new(diagnosis.indexes.clone())),
    )
    .unwrap();
    let request = PublishedResourceQuery {
        selection: culprit_protocol::PublishedResourceRequest {
            as_of: "2030-01-01T00:00:00Z".into(),
            window: Some(requested()),
            after: None,
            page_rows: 1,
        },
        recovery_store_id: range.store_id().into(),
        database: Some(database),
        servers: vec![],
        clock: PublishedResourceClock::NativeWindowCandidates,
        content: PublishedResourceContent::QueryHistory,
        rules: culprit_evidence::analytical::test_support::reader_rules(),
    };
    let contract = &range.manifest().contract;
    let count = async || {
        let (arrival, _) = reader.window_arrival(contract, &request, EvidenceReadBudget::default()).await.unwrap();
        arrival.unanalyzed_intervals
    };
    assert_eq!(count().await, 9, "every interval with a published read, whatever its reads disagree on");
    // Without the table's name, WHERE reads the replaced RangeId and finds no row to copy.
    server.execute(&format!(
        "INSERT INTO CulpritPublishedRangesV1 SELECT P.* REPLACE(lower(hex(SHA256('covers one'))) AS RangeId,replaceAll(P.SourceDescription,'{input}','{covered}') AS SourceDescription) FROM CulpritPublishedRangesV1 AS P WHERE P.RangeId='{}'",
        range.manifest().range_id
    ));
    assert_eq!(count().await, 8, "an analysis of one read covers the interval");
    answers_like_the_double(&server, &catalog, contract, &request).await;
}

/// The same poll with and without rows and twice at one time, and catalogs of two kinds.
fn polls_and_catalogs(target: &culprit_protocol::CollectionTarget) -> Vec<IntervalRead> {
    use crate::capture_fixtures::window_parts::{look, no_tables, settings};
    let polls = [true, false, true].map(|saw| look(target.clone(), "running-statements", "2020-01-01T10:00:00Z", saw));
    let read = ["2020-01-01T10:00:00Z", "2020-01-01T10:00:01Z"];
    let captures = polls.into_iter().chain([settings(target.clone(), read), no_tables(target.clone(), read)]);
    let read = |(number, (source, records)): (usize, (CollectionDescription, Vec<_>))| {
        let revision = culprit_model::CaptureRevision {
            outbox_id: "polls".into(),
            owner_epoch: "1".into(),
            sequence: (number + 1).to_string(),
        };
        let observation_id = format!("read-of-its-own-{number}");
        let capture = culprit_model::CaptureIdentity { observation_id, revision: Some(revision) };
        IntervalRead { source, records, capture, published: true, loses_a_row: false }
    };
    captures.enumerate().map(read).collect()
}

/// The other tests of the read ask a warehouse in memory, so that one has to answer like this one.
async fn answers_like_the_double(
    server: &Server,
    catalog: &SchemaCatalog,
    contract: &culprit_evidence::delivery::contract::Contract,
    request: &culprit_evidence::analytical::evidence::PublishedResourceQuery,
) {
    use culprit_evidence::analytical::evidence::WindowPartsQuery;
    let schema = catalog.publication();
    let columns = schema.verification_columns();
    let columns: Vec<_> = columns.iter().map(|column| (column.name.as_str(), column.kind.as_str())).collect();
    let published = format!(
        "SELECT {} FROM CulpritPublishedRangesV1 WHERE DatabaseSelector={{database:String}}",
        schema.verification_projection()
    );
    let database = request.database.as_ref().unwrap().key().to_owned();
    let rows = server.values(published, BTreeMap::from([("database".into(), database)]), &columns).await;
    let published: Vec<_> = rows.iter().map(|row| schema.logical_values(row).unwrap()).collect();
    let store = culprit_store_clickhouse::evidence::ClickHouseReadStore::new(server.client.clone()).unwrap();
    let ask = async || store.window_arrival(contract, request, 1024 * 1024).await.unwrap();
    let history = |answer: &culprit_evidence::analytical::read_store::AnalyticalReadPage| {
        serde_json::from_str::<Vec<String>>(answer.rows[0][3].as_str().unwrap()).unwrap()
    };
    let this_year = chrono::Utc::now().format(",\"%Y-").to_string();
    let arrived = history(&ask().await);
    assert!(!arrived.is_empty() && arrived.iter().all(|interval| interval.contains(&this_year)), "{arrived:?}");
    // As the guide leaves rows that were there before the column: for them the time of collection counts.
    server.execute("ALTER TABLE CulpritPublishedRangesV1 UPDATE ArrivedAt=toDateTime64(0,9,'UTC') WHERE 1 SETTINGS mutations_sync=2");
    let answer = ask().await;
    assert!(!published.is_empty() && answer.rows[0][1].as_u64().is_some_and(|captures| captures > 0));
    let double = culprit_evidence::analytical::test_support::window_arrival(&published, request);
    assert_eq!(answer.rows, double.rows);
    let instant = |at: &str| culprit_model::UtcInstant::parse(at).unwrap();
    // Before anything was collected, between two reads of the archive, and long after all of them.
    for (moments, catalogs) in
        [(vec!["2020-01-01T11:00:00Z"], 0), (vec!["2020-01-01T11:00:00Z", "2029-01-01T00:00:00Z"], 1)]
    {
        let catalogs_as_of = moments.iter().map(|at| instant(at)).collect();
        let asked = WindowPartsQuery { window: request.clone(), catalogs_as_of };
        let named = store.window_parts(contract, &asked, 1024 * 1024).await.unwrap();
        assert!(named.rows.len() >= 3 + catalogs, "polls and catalogs: {:?}", named.rows);
        let double = culprit_evidence::analytical::test_support::window_parts(&published, &asked);
        assert_eq!(named.rows, double.rows, "{moments:?}");
    }
}

/// Five databases, each with 320 runtime and 320 wait rows an hour and six reads of every interval, for 14 days.
#[tokio::test]
#[ignore = "requires the owned ClickHouse container from dev/smoke-clickhouse.py"]
async fn a_long_window_counts_one_read_per_interval_and_prints_its_cost() {
    const HOURS: u64 = 14 * 24;
    const READS: u64 = 6;
    const ROWS: u64 = 320;
    let server = Server::new();
    server.deploy();
    let catalog = SchemaCatalog::new().unwrap();
    let read = cases().remove(0).reads.remove(0);
    let assets = install(&server, &catalog, &read, LABEL).await;
    let range = deliver(&server, &catalog, read).await;
    let manifest = range.manifest();
    let batch = |stream| &manifest.batches.iter().find(|batch| batch.stream == stream).unwrap().batch_id;
    let (runtime, waits) = (batch(TelemetryStream::QueryRuntime), batch(TelemetryStream::QueryWaits));
    let template = &manifest.range_id;
    let id = |database: u64, hour: &str, read: &str| {
        format!("lower(hex(SHA256(concat('{database}/',toString({hour}),'/',toString({read})))))")
    };
    for database in 0..5 {
        // Only the first database keeps its label. The others are there to be left out.
        let resource = if database == 0 { "ResourceId".into() } else { format!("repeat('{database}',64)") };
        let reads = |hour: &str, read: &str| {
            let start = format!("(toDateTime64('2020-02-01 00:00:00',9,'UTC')+toIntervalHour({hour}))");
            format!(
                "{} AS RangeId,{resource} AS ResourceId,{read}+1 AS CaptureSequence,toString({hour}) AS IntervalId,{start} AS IntervalFrom,{start}+toIntervalHour(1) AS IntervalUntil,{start}+toIntervalMinute(10*{read}+15) AS CollectedFrom,{start}+toIntervalMinute(10*{read}+15) AS CollectedUntil",
                id(database, hour, read)
            )
        };
        let (hour, revision) = (format!("intDiv(N.number,{READS})"), format!("(N.number%{READS})"));
        server.send(
            &format!(
                "INSERT INTO CulpritPublishedRangesV1 SELECT P.* REPLACE({},'[{{\"batch_id\":\"{runtime}\",\"table\":\"CulpritQueryRuntimeV1\",\"rows\":{ROWS},\"delivery_required\":true}},{{\"batch_id\":\"{waits}\",\"table\":\"CulpritQueryWaitsV1\",\"rows\":{ROWS},\"delivery_required\":true}}]' AS Batches) FROM CulpritPublishedRangesV1 AS P CROSS JOIN numbers({}) AS N WHERE P.RangeId='{template}'",
                reads(&hour, &revision),
                HOURS * READS
            ),
            &[],
            120,
        );
        // Only the search for unpublished rows can meet another database, and it reads no waits.
        let tables = if database == 0 {
            &["CulpritQueryRuntimeV1", "CulpritQueryWaitsV1"][..]
        } else {
            &["CulpritQueryRuntimeV1"][..]
        };
        let (hour, revision) =
            (format!("intDiv(N.number,{})", READS * ROWS), format!("(intDiv(N.number,{ROWS})%{READS})"));
        for table in tables {
            server.send(
                &format!(
                    "INSERT INTO {table} SELECT R.* REPLACE({},N.number%{ROWS}+1 AS RowOrdinal) FROM {table} AS R CROSS JOIN numbers({}) AS N WHERE R.RangeId='{template}' AND R.RowOrdinal=1",
                    reads(&hour, &revision),
                    HOURS * READS * ROWS
                ),
                &[],
                300,
            );
        }
    }
    let per_row = format!(
        "SELECT toString(Executions) FROM CulpritQueryRuntimeV1 WHERE RangeId='{template}' AND RowOrdinal=1 FORMAT TSV"
    );
    let per_row = server.send(&per_row, &[], 30).trim().parse::<u64>().unwrap();
    for (name, until, hours) in [("24 hours", "2020-02-02 00:00:00", 24), ("14 days", "2020-02-15 00:00:00", HOURS)] {
        let query_id = format!("cost-of-{hours}-hours");
        let settings = [
            ("query_id", query_id.as_str()),
            ("param_resource", LABEL),
            ("param_window_from", "2020-02-01 00:00:00"),
            ("param_window_until", until),
        ];
        let answer = server.send(&format!("{} FORMAT TSV", example(&assets, "query-store-executions")), &settings, 300);
        assert_eq!(answer.trim(), format!("{}\t{hours}\t0\t0\t0\t0", hours * ROWS * per_row), "{name}");
        assert_planned_at_most(&server, &query_id, 1_500).await;
    }
    // Somebody or an alarm asks these all the time. The server counted 563, 727, 488 and 343 when these limits were set,
    // and 2,203, 1,919, 6,341 and 854 while each still planned the same thing several times. That is its own counter, which
    // is several times higher than the number of selects in the text of the views.
    let looked_at =
        [("status", 580), ("fleet-summary", 750), ("answer-window", 500), ("new-high-findings-alert-window", 355)];
    for (name, limit) in looked_at {
        let query_id = format!("cost-of-{name}");
        let settings = [
            ("query_id", query_id.as_str()),
            ("param_resource", LABEL),
            ("param_window_from", "2020-02-01 00:00:00"),
            ("param_window_until", "2020-02-02 00:00:00"),
        ];
        server.send(&format!("{} FORMAT TSV", example(&assets, name)), &settings, 300);
        assert_planned_at_most(&server, &query_id, limit).await;
    }
}

/// Every use of a view or a named subquery is planned again. With 17,000 of them, planning alone took 30 seconds on a
/// small server. The number is the same on any machine.
async fn assert_planned_at_most(server: &Server, query_id: &str, limit: u64) {
    let logged = format!(
        "SELECT query_duration_ms,read_rows,formatReadableSize(read_bytes),formatReadableSize(memory_usage),ProfileEvents['SelectQueriesWithSubqueries'] FROM system.query_log WHERE type='QueryFinish' AND query_id='{query_id}' ORDER BY event_time_microseconds DESC LIMIT 1 FORMAT TSV"
    );
    // The server answers first and writes its log afterwards.
    let mut cost = String::new();
    for _ in 0..40 {
        server.execute("SYSTEM FLUSH LOGS");
        cost = server.send(&logged, &[], 30);
        if !cost.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    let cost = cost.trim().split('\t').collect::<Vec<_>>();
    let [duration, rows, bytes, memory, subqueries] = cost.as_slice() else { panic!("the query log lacks {query_id}") };
    println!("{query_id}: {duration} ms, {rows} rows and {bytes} read, {memory} of memory, {subqueries} subqueries");
    let subqueries = subqueries.parse::<u64>().unwrap();
    assert!(
        (1..=limit).contains(&subqueries),
        "{query_id}: {subqueries} subqueries, so a view asks for another too often"
    );
}
