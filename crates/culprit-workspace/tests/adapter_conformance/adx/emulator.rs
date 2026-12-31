//! Functional query/mapping correctness only. The Kusto emulator is never used for capacity or performance tests.

use culprit_model::{error_detail::DeliveryProblem, identity::SharedResourceKind};
pub(crate) mod query_helpers;
use async_trait::async_trait;
use culprit_core::evidence::CommittedRange;

use crate::adapter_conformance::store_conformance::{assert_a_log_is_found_by_what_it_lacks, reads_of_a_log};
use crate::capture_fixtures::Recovery;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::test_support::Blobs;
use culprit_evidence::analytical::write_store::{AnalyticalStore as _, declared_columns};
use culprit_evidence::delivery::recovery::reopen;
use culprit_model::error::Result;
use culprit_native_collector::collector::delivery::sink::*;
use culprit_store_adx::catalog::SchemaCatalog;
use culprit_store_adx::client;
use culprit_store_adx::client::QueryRequest;
use culprit_store_adx::client::QueryTransport;
use culprit_store_adx::deployment::DeploymentAssets;
use culprit_store_adx::ready::ReadyDispatcher;
use culprit_store_adx::response::Column;
use culprit_store_adx::response::QueryTable;
use culprit_store_adx::sink::AdxStore;
use query_helpers::ArrivalCase;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

/// Identify the synthetic DDL or ingestion operation without printing inline payloads.
fn operation(text: &str) -> String {
    text.lines().next().unwrap_or_default().split_whitespace().take(4).collect::<Vec<_>>().join(" ")
}

/// Kusto may reject a generated function with plain text before it produces a JSON envelope.
/// Only these synthetic definitions have safe diagnostics. Ingestion errors can echo the input.
fn rejection_detail(command: &str, body: &[u8]) -> String {
    const MAX_DETAIL_BYTES: usize = 1024;
    let size = body.len();
    if command.starts_with(".create-or-alter function ") || command.starts_with(".create function ") {
        let detail = String::from_utf8_lossy(&body[..size.min(MAX_DETAIL_BYTES)]);
        format!("{size} bytes, {detail:?}")
    } else {
        format!("{size} bytes")
    }
}

#[test]
fn only_generated_function_rejections_show_a_bounded_diagnostic() {
    let rejection = format!("Unknown column\n{}tail", "x".repeat(4096));
    let detail = rejection_detail(".create-or-alter function FriendlySmoke()", rejection.as_bytes());
    assert!(detail.contains("Unknown column") && !detail.contains("tail") && !detail.contains('\n'));
    for command in [".ingest inline into table T", ".show functions"] {
        assert_eq!(rejection_detail(command, rejection.as_bytes()), format!("{} bytes", rejection.len()));
    }
}

/// What the emulator had to do since the last line about it.
struct Part {
    since: Instant,
    commands: usize,
    questions: usize,
}
impl Part {
    fn begin() -> Self {
        Self { since: Instant::now(), commands: 0, questions: 0 }
    }
}

struct Emulator {
    port: u16,
    /// As many questions at once as it has processors. More would only share them.
    places: Semaphore,
    part: Mutex<Part>,
}
impl Emulator {
    /// The one that the supervisor started for this test.
    fn owned() -> Arc<Self> {
        let given = |name: &str| {
            let value = std::env::var(name).unwrap_or_else(|_| panic!("dev/smoke-adx.py sets {name}"));
            value.parse::<u16>().ok().filter(|number| *number > 0).unwrap_or_else(|| panic!("{name}={value}"))
        };
        let places = Semaphore::new(given("CULPRIT_TEST_KUSTO_CPUS").into());
        Arc::new(Self { port: given("CULPRIT_TEST_KUSTO_PORT"), places, part: Mutex::new(Part::begin()) })
    }
    /// Says where the time of a test went. It measures the test, never the emulator.
    fn finished(&self, what: &str) {
        let Part { since, commands, questions } = std::mem::replace(&mut *self.part.lock().unwrap(), Part::begin());
        eprintln!("{:6.1} s, {commands:3} commands, {questions:3} questions: {what}", since.elapsed().as_secs_f64());
    }
    #[track_caller]
    fn management(&self, database: bool, text: &str) -> Value {
        self.management_result(database, text)
            .unwrap_or_else(|error| panic!("owned emulator {}: {error:?}", operation(text)))
    }
    fn management_result(&self, database: bool, text: &str) -> Result<Value> {
        self.part.lock().unwrap().commands += 1;
        let mut body = json!({"csl":text});
        if database {
            body["db"] = json!("CulpritFixture");
        }
        let agent = culprit_http::direct_agent(false, Duration::from_secs(45));
        let mut response = agent
            .post(format!("http://127.0.0.1:{}/v1/rest/mgmt", self.port))
            // Ask Kusto for the same structured errors as the warehouse client.
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .send(body.to_string())
            .map_err(|_| DeliveryProblem::Transport.error())?;
        let status = response.status();
        let bytes = response
            .body_mut()
            .with_config()
            .limit(16 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| DeliveryProblem::Transport.error())?;
        let rejected = || {
            eprintln!("Owned emulator {} HTTP {status}: {}", operation(text), rejection_detail(text, &bytes));
            DeliveryProblem::Transport.error()
        };
        if !status.is_success() {
            return Err(rejected());
        }
        let reply: Value = serde_json::from_slice(&bytes).map_err(|error| {
            eprintln!("Owned emulator {} HTTP {status}, {} bytes, invalid JSON: {error}", operation(text), bytes.len());
            DeliveryProblem::Integrity.error()
        })?;
        if reply.get("error").is_some() || reply.get("Exceptions").is_some() {
            return Err(rejected());
        }
        Ok(reply)
    }
    fn ingest(&self, table: &str, bytes: &[u8]) {
        let text = std::str::from_utf8(bytes).unwrap();
        self.management(true,&format!(".ingest inline into table {table} with (format=\"json\",ingestionMappingReference=\"{table}Mapping\") <|\n{text}"));
    }
    /// The answer, and how long it took once the question had a place.
    async fn ask(&self, request: QueryRequest) -> (Result<QueryTable>, Duration) {
        let _place = self.places.acquire().await.unwrap();
        self.part.lock().unwrap().questions += 1;
        let (port, text, started) = (self.port, request.text.clone(), Instant::now());
        // The client keeps its thread until the answer is there.
        let result = tokio::task::spawn_blocking(move || client::emulator_query(port, request)).await.unwrap();
        if result.is_err() {
            // Every request here is this fixture's synthetic SQL/KQL, never a source or cloud credential.
            const DIAGNOSTIC_CHARS: usize = 4096;
            eprintln!(
                "Owned emulator failed synthetic query: {}",
                text.chars().take(DIAGNOSTIC_CHARS).collect::<String>()
            );
        }
        (result, started.elapsed())
    }
    async fn values(&self, text: String, parameters: BTreeMap<String, Value>, columns: Vec<Column>) -> Vec<Vec<Value>> {
        self.query(QueryRequest {
            text,
            parameters,
            columns,
            row_limit: 10_000,
            byte_limit: culprit_store_adx::response::MAX_RESPONSE_BYTES,
        })
        .await
        .unwrap()
        .rows
    }
    async fn count(&self, function: &str, range: &CommittedRange, current: bool) -> u64 {
        let clock =
            if current { "datetime(2020-01-01T12:05:00Z),1h" } else { "datetime(2019-01-01),datetime(2021-01-01)" };
        let text = format!(
            "declare query_parameters(c:string,s:string,d:string); {function}(c,s,d,{clock}) | summarize N=count()"
        );
        self.values(text, scope(range), vec![Column { column_name: "N".into(), column_type: "long".into() }]).await[0]
            [0]
        .as_u64()
        .unwrap()
    }
}
#[async_trait]
impl QueryTransport for Emulator {
    fn destination(&self) -> &str {
        "adx:test"
    }
    async fn query(&self, request: QueryRequest) -> Result<QueryTable> {
        self.ask(request).await.0
    }
}
fn scope(range: &CommittedRange) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("c".into(), json!(range.manifest().contract.id().unwrap())),
        ("s".into(), json!(range.store_id())),
        ("d".into(), json!(range.manifest().source.target.telemetry_id().unwrap())),
    ])
}
struct Scenario {
    _scratch: tempfile::TempDir,
    range: CommittedRange,
    sink: culprit_native_collector::collector::analytical::sink::AnalyticalSink<culprit_core::evidence::NativeRange>,
    blobs: Arc<Blobs>,
    ingested: Mutex<BTreeSet<String>>,
}
impl Scenario {
    async fn new(recovery: Recovery, emulator: Arc<Emulator>) -> Self {
        let scratch = tempfile::tempdir().unwrap();
        let recovery = Arc::new(recovery);
        let range = reopen(recovery.as_ref(), &recovery.manifest.range_id).await.unwrap();
        let blobs = Arc::new(Blobs::default());
        let sink = crate::adapter_conformance::adx::test_support::event_grid_sink(
            range.manifest().contract.clone(),
            recovery,
            blobs.clone(),
            emulator,
            scratch.path(),
        )
        .unwrap();
        Self { _scratch: scratch, range, sink, blobs, ingested: Mutex::new(BTreeSet::new()) }
    }
    async fn dispatch(&self, emulator: &Emulator) {
        dispatch_range(&self.sink, &self.range, &DeliveryAttempt::new(1).unwrap()).await.unwrap();
        self.ingest(emulator);
    }
    fn ingest(&self, emulator: &Emulator) {
        let objects = self.blobs.objects.lock().unwrap();
        let mut ingested = self.ingested.lock().unwrap();
        for (key, bytes) in objects.iter().filter(|(key, _)| key.starts_with("ready/")) {
            if ingested.insert(key.clone()) {
                emulator.ingest(key.split('/').nth(1).unwrap(), bytes);
            }
        }
    }
    async fn publish(&self, emulator: &Emulator) {
        let verified = verify(&self.sink, &self.range, VerificationBudget::default()).await.unwrap();
        let publication = self.sink.publish(&verified, &DeliveryAttempt::new(2).unwrap()).await.unwrap();
        assert!(!self.sink.publication_visible(&publication, &self.range).await.unwrap());
        self.ingest(emulator);
        match self.sink.publication_visible(&publication, &self.range).await {
            Ok(visible) => assert!(visible),
            Err(error) => {
                self.describe_publication(emulator).await;
                panic!("synthetic publication readback failed: {error:?}");
            }
        }
    }
    async fn describe_publication(&self, emulator: &Emulator) {
        let catalog = SchemaCatalog::new().unwrap();
        let schema = catalog.publication();
        let stored = {
            let objects = self.blobs.objects.lock().unwrap();
            serde_json::from_slice::<Value>(
                objects.iter().find(|(key, _)| key.starts_with("ready/CulpritPublishedRangesV1/")).unwrap().1,
            )
            .unwrap()
        };
        let text = format!(
            "declare query_parameters(pRange:string); {} | where RangeId == pRange | project {} | take 1",
            schema.table(),
            schema.verification_projection()
        );
        let rows = emulator
            .values(
                text,
                BTreeMap::from([("pRange".into(), json!(self.range.manifest().range_id))]),
                schema.verification_columns(),
            )
            .await;
        for (column, actual) in schema.columns().iter().zip(&rows[0]) {
            let expected = column.kind.returned(&stored[&column.name], column.nullable).unwrap();
            let normalized = column.kind.returned(actual, column.nullable);
            if normalized.as_ref().ok() != Some(&expected) {
                // This test uses synthetic fixtures only; retain useful readback evidence without changing
                // production errors or relaxing any membership/value verification.
                eprintln!(
                    "Synthetic control column {}: expected={expected:?}, returned={actual:?}, normalized={normalized:?}",
                    column.name
                );
            }
        }
    }
}
/// Exercise an incomplete schema and its repair before installing mappings and functions that need that column.
async fn missing_tables_and_columns(emulator: &Arc<Emulator>) {
    let ingestion = Arc::new(ReadyDispatcher::new(Arc::new(Blobs::default())));
    let store = AdxStore::new(emulator.clone(), ingestion).unwrap();
    let tables = declared_columns(&SchemaCatalog::new().unwrap()).into_keys().collect::<Vec<_>>();
    assert_eq!(store.missing_columns().await.unwrap(), tables);
    let assets = DeploymentAssets::new().unwrap();
    let (creates, dependents): (Vec<_>, Vec<_>) =
        assets.commands.iter().partition(|command| command.starts_with(".create table "));
    for command in creates {
        emulator.management(true, command);
    }
    emulator.finished("the tables of the deployment");
    assert_eq!(store.missing_columns().await.unwrap(), Vec::<String>::new());
    emulator.management(true, ".drop column CulpritCollectorConnectionsV1.Purpose");
    assert_eq!(store.missing_columns().await.unwrap(), ["CulpritCollectorConnectionsV1.Purpose (string)"]);
    emulator.management(true, ".create-merge table CulpritCollectorConnectionsV1 (Purpose:string)");
    assert_eq!(store.missing_columns().await.unwrap(), Vec::<String>::new());
    for command in dependents {
        emulator.management(true, command);
    }
}

// The supervisor gives each case a fresh emulator. An arrival case changes the ingestion-time policy,
// and a publication case must begin before any other resource is visible.
async fn database() -> (Arc<Emulator>, SchemaCatalog) {
    let emulator = Emulator::owned();
    emulator.management(false,".create database CulpritFixture persist (@\"/kustodata/dbs/CulpritFixture/md\", @\"/kustodata/dbs/CulpritFixture/data\")");
    missing_tables_and_columns(&emulator).await;
    emulator.finished("the mappings, policies and functions of the deployment");
    (emulator, SchemaCatalog::new().unwrap())
}

#[tokio::test]
#[ignore = "Run only through dev/smoke-adx.py on its owned x86 Linux emulator; no Azure/ADX resources are used."]
async fn published_diagnoses() {
    let (emulator, catalog) = database().await;
    query_helpers::published_diagnoses(&emulator, &catalog).await;
}

#[tokio::test]
#[ignore = "Run only through dev/smoke-adx.py on its owned x86 Linux emulator; no Azure/ADX resources are used."]
async fn incident_arrivals() {
    let (emulator, catalog) = database().await;
    query_helpers::incident_arrivals(&emulator, &catalog, ArrivalCase::Incidents).await;
}

#[tokio::test]
#[ignore = "Run only through dev/smoke-adx.py on its owned x86 Linux emulator; no Azure/ADX resources are used."]
async fn new_finding_alerts_first_window() {
    let (emulator, catalog) = database().await;
    query_helpers::incident_arrivals(&emulator, &catalog, ArrivalCase::FirstFindingAlerts).await;
}

#[tokio::test]
#[ignore = "Run only through dev/smoke-adx.py on its owned x86 Linux emulator; no Azure/ADX resources are used."]
async fn new_finding_alerts_next_window() {
    let (emulator, catalog) = database().await;
    query_helpers::incident_arrivals(&emulator, &catalog, ArrivalCase::LaterFindingAlerts).await;
}

#[tokio::test]
#[ignore = "Run only through dev/smoke-adx.py on its owned x86 Linux emulator; no Azure/ADX resources are used."]
async fn several_analyses() {
    let (emulator, catalog) = database().await;
    query_helpers::several_analyses(&emulator, &catalog).await;
}

#[tokio::test]
#[ignore = "Run only through dev/smoke-adx.py on its owned x86 Linux emulator; no Azure/ADX resources are used."]
async fn operational_views() {
    let (emulator, catalog) = database().await;
    query_helpers::operational_views(&emulator, &catalog).await;
}

#[tokio::test]
#[ignore = "Run only through dev/smoke-adx.py on its owned x86 Linux emulator; no Azure/ADX resources are used."]
async fn functional_contract_and_canonical_sets() {
    let (emulator, catalog) = database().await;
    query_helpers::query_store_views(&emulator, &catalog).await;
    provider_incident_readback(&emulator, &catalog).await;
    emulator.finished("the captures of the providers");
    shared_resource_scopes(&emulator, &catalog).await;
    emulator.finished("the shared resources");
    log_of_a_server(&emulator, &catalog).await;
    emulator.finished("the log of a server");
    let first =
        Scenario::new(crate::adapter_conformance::sample_recovery("adx:test", catalog.digest()), emulator.clone())
            .await;
    first.dispatch(&emulator).await;
    assert_eq!(emulator.count("CulpritResourceSamplesV2Rows", &first.range, false).await, 0);
    first.publish(&emulator).await;
    assert_eq!(emulator.count("CulpritResourceSamplesV2Rows", &first.range, false).await, 1);
    // Repeated native data delivery cannot multiply totals.
    {
        let objects = first.blobs.objects.lock().unwrap();
        let bytes = objects.iter().find(|(key, _)| key.starts_with("ready/CulpritResourceSamplesV2/")).unwrap().1;
        emulator.ingest("CulpritResourceSamplesV2", bytes);
    }
    assert_eq!(emulator.count("CulpritResourceSamplesV2Rows", &first.range, false).await, 1);
    let (manifest, mut row) = crate::capture_fixtures::fixture();
    let TelemetryRecord::ResourceSample(culprit_core::telemetry::ResourceSampleRecord::Portable(sample)) =
        &mut row.record
    else {
        unreachable!()
    };
    sample.metrics[0].value = Some(30.0);
    let later = Scenario::new(
        Recovery::capture("adx:test", catalog.digest(), manifest.source, vec![row.record], 3),
        emulator.clone(),
    )
    .await;
    later.dispatch(&emulator).await;
    // A new unpublished observation cannot hide the earlier published measurement.
    let query = "declare query_parameters(c:string,s:string,d:string); CulpritResourceSamplesV2Rows(c,s,d,datetime(2019),datetime(2021)) | project Cpu=todouble(Metrics[0].value)";
    let columns = vec![Column { column_name: "Cpu".into(), column_type: "real".into() }];
    assert_eq!(emulator.values(query.into(), scope(&first.range), columns.clone()).await, vec![vec![json!(12.5)]]);
    later.publish(&emulator).await;
    assert_eq!(emulator.values(query.into(), scope(&first.range), columns.clone()).await, vec![vec![json!(30.0)]]);
    let [(source, records), partial, (mut empty_source, empty_records), unavailable]: [(
        CollectionDescription,
        Vec<TelemetryRecord>,
    ); 4] = crate::capture_fixtures::activity::activity_evidence_cases().try_into().unwrap();
    let expected_active = records.len() as u64;
    let active =
        Scenario::new(Recovery::capture("adx:test", catalog.digest(), source, records, 4), emulator.clone()).await;
    active.dispatch(&emulator).await;
    active.publish(&emulator).await;
    assert_eq!(emulator.count("CulpritActivityV1Current", &active.range, true).await, expected_active);
    for (sequence, (source, records)) in [(401, partial), (402, unavailable)] {
        let incomplete =
            Scenario::new(Recovery::capture("adx:test", catalog.digest(), source, records, sequence), emulator.clone())
                .await;
        incomplete.dispatch(&emulator).await;
        incomplete.publish(&emulator).await;
        assert_eq!(
            emulator.count("CulpritActivityV1Current", &active.range, true).await,
            expected_active,
            "partial or unavailable activity cannot clear the last qualified complete set"
        );
    }
    let SourceObservation::Activity { snapshot, .. } = &mut empty_source.observation else { unreachable!() };
    snapshot.epoch = Some("restarted-native-epoch".into());
    let empty = Scenario::new(
        Recovery::capture("adx:test", catalog.digest(), empty_source, empty_records, 403),
        emulator.clone(),
    )
    .await;
    empty.dispatch(&emulator).await;
    assert_eq!(emulator.count("CulpritActivityV1Current", &active.range, true).await, expected_active);
    empty.publish(&emulator).await;
    assert_eq!(emulator.count("CulpritActivityV1Current", &active.range, true).await, 0);
    let counter =
        Scenario::new(crate::common::waits("adx:test", catalog.digest(), 6, false, true), emulator.clone()).await;
    counter.dispatch(&emulator).await;
    counter.publish(&emulator).await;
    assert_eq!(emulator.count("CulpritWaitCountersV1Current", &counter.range, true).await, 1);
    let text = "declare query_parameters(c:string,s:string,d:string); CulpritWaitCountersV1Current(c,s,d,datetime(2020-01-01T12:05:00Z),1h) | project Tasks=tostring(WaitingTasks), Ms=tostring(WaitTimeMs), ResetKind";
    let exact_columns = ["Tasks", "Ms", "ResetKind"]
        .into_iter()
        .map(|name| Column { column_name: name.into(), column_type: "string".into() })
        .collect();
    assert_eq!(
        emulator.values(text.into(), scope(&counter.range), exact_columns).await,
        vec![vec![json!("9007199254740993"), json!("9223372036854775807"), json!("unknown")]]
    );
    let partial =
        Scenario::new(crate::common::waits("adx:test", catalog.digest(), 7, true, false), emulator.clone()).await;
    partial.dispatch(&emulator).await;
    partial.publish(&emulator).await;
    assert_eq!(emulator.count("CulpritWaitCountersV1Current", &counter.range, true).await, 1);
    let cleared =
        Scenario::new(crate::common::waits("adx:test", catalog.digest(), 8, true, true), emulator.clone()).await;
    cleared.dispatch(&emulator).await;
    cleared.publish(&emulator).await;
    assert_eq!(emulator.count("CulpritWaitCountersV1Current", &counter.range, true).await, 0);
    let history =
        Scenario::new(crate::common::collector::interval_queries("adx:test", catalog.digest()), emulator.clone()).await;
    history.dispatch(&emulator).await;
    history.publish(&emulator).await;
    assert_eq!(emulator.count("CulpritQueryRuntimeV1Rows", &history.range, false).await, 1);
    let runtime_query = "declare query_parameters(c:string,s:string,d:string); CulpritQueryRuntimeV1Rows(c,s,d,datetime(2019),datetime(2021)) | project N=tostring(Executions), PageBytes=tolong(Metrics[1].unit.bytes_per_page), HasPlan=HasPlanDefinitionId";
    let runtime_columns = [("N", "string"), ("PageBytes", "long"), ("HasPlan", "bool")]
        .into_iter()
        .map(|(name, kind)| Column { column_name: name.into(), column_type: kind.into() })
        .collect();
    assert_eq!(
        emulator.values(runtime_query.into(), scope(&history.range), runtime_columns).await,
        vec![vec![json!("9007199254740993"), json!(16384), json!(false)]]
    );
    let wait_query = "declare query_parameters(c:string,s:string,d:string); CulpritQueryWaitsV1Rows(c,s,d,datetime(2019),datetime(2021)) | project TimeUnit, Total=todouble(TotalWait.value), HasAverage=isnotnull(AverageWait)";
    let wait_columns = [("TimeUnit", "string"), ("Total", "real"), ("HasAverage", "bool")]
        .into_iter()
        .map(|(name, kind)| Column { column_name: name.into(), column_type: kind.into() })
        .collect();
    assert_eq!(
        emulator.values(wait_query.into(), scope(&history.range), wait_columns).await,
        vec![vec![json!("microseconds"), json!(1.25), json!(false)]]
    );
    let cumulative =
        Scenario::new(crate::common::collector::cumulative_queries("adx:test", catalog.digest()), emulator.clone())
            .await;
    cumulative.dispatch(&emulator).await;
    cumulative.publish(&emulator).await;
    let cumulative_query = "declare query_parameters(c:string,s:string,d:string); CulpritOperationalV1Current(c,s,d,datetime(2020-01-01T12:05:00Z),1h) | project RangeKind, N=tostring(Details.totals[0].total.value), Reset=tostring(Details.reset.kind)";
    let cumulative_columns = ["RangeKind", "N", "Reset"]
        .into_iter()
        .map(|name| Column { column_name: name.into(), column_type: "string".into() })
        .collect();
    assert_eq!(
        emulator.values(cumulative_query.into(), scope(&cumulative.range), cumulative_columns).await,
        vec![vec![json!("current"), json!("9007199254740993"), json!("unknown")]]
    );
    // Unexpected late landing members invalidate that capture rather than changing trusted totals.
    {
        let objects = later.blobs.objects.lock().unwrap();
        let mut row: Value = serde_json::from_slice(
            objects.iter().find(|(key, _)| key.starts_with("ready/CulpritResourceSamplesV2/")).unwrap().1,
        )
        .unwrap();
        row["RowOrdinal"] = json!(99);
        emulator.ingest("CulpritResourceSamplesV2", &serde_json::to_vec(&row).unwrap());
    }
    assert!(verify(&later.sink, &later.range, VerificationBudget::default()).await.is_err());
    assert_eq!(emulator.values(query.into(), scope(&first.range), columns).await, vec![vec![json!(12.5)]]);
    emulator.finished("the canonical sets");
    query_helpers::freshness::assert_operator_answers(&emulator, &catalog).await;
    emulator.finished("what an operator reads about the delay");
}

async fn provider_incident_readback(emulator: &Arc<Emulator>, catalog: &SchemaCatalog) {
    use culprit_evidence::analytical::evidence::*;
    use culprit_evidence::analytical::indexes::ProjectionIndexes;

    let cases = [
        crate::capture_fixtures::clickhouse::clickhouse_archive_capture(),
        crate::capture_fixtures::galera::galera_evidence(crate::capture_fixtures::galera::GaleraCase::NonPrimary),
        crate::capture_fixtures::galera::galera_evidence(crate::capture_fixtures::galera::GaleraCase::Disconnected),
        crate::capture_fixtures::diagnostic_originals::ysql_storage_wait_evidence(),
        crate::capture_fixtures::jobs::jobs_evidence(crate::capture_fixtures::jobs::JobsCase::MaterializationDeadline),
        crate::capture_fixtures::group_replication::group_replication_evidence(
            crate::capture_fixtures::group_replication::GroupReplicationCase::MemberError,
        ),
        crate::capture_fixtures::group_replication::group_replication_evidence(
            crate::capture_fixtures::group_replication::GroupReplicationCase::Unreachable,
        ),
    ];
    let samples = cases
        .into_iter()
        .chain(crate::capture_fixtures::mysql_digest::mysql_digest_windows())
        .map(|case| (EvidenceFamily::OperationalSamples, case))
        .chain([(
            EvidenceFamily::ReplicationSamples,
            crate::capture_fixtures::replication::replication_evidence(
                crate::capture_fixtures::replication::ReplicationCase::MySqlPurgedGtids,
            ),
        )]);
    for (index, (family, (source, records))) in samples.enumerate() {
        let recovery =
            Recovery::capture("adx:test", catalog.digest(), source.clone(), records.clone(), 51_000 + index as u64);
        let scenario = Scenario::new(recovery, emulator.clone()).await;
        scenario.dispatch(emulator).await;
        scenario.publish(emulator).await;
        let reader = culprit_store_adx::evidence::new(
            emulator.clone(),
            Arc::new(ProjectionIndexes::new(scenario.blobs.clone())),
        )
        .unwrap();
        let capture =
            reader.read_capture(&scenario.range, &[family], EvidenceReadBudget::default(), None).await.unwrap();
        if family == EvidenceFamily::ReplicationSamples {
            crate::capture_fixtures::replication::assert_replication_capture(&capture, &source, &records);
        } else {
            crate::capture_fixtures::assert_operational_capture(&capture, &source, &records);
        }
    }
}

async fn log_of_a_server(emulator: &Arc<Emulator>, catalog: &SchemaCatalog) {
    let mut reads = Vec::new();
    for (sequence, (source, rows)) in (1_600..).zip(reads_of_a_log()) {
        let recovery = Recovery::capture("adx:test", catalog.digest(), source, rows, sequence);
        let scenario = Scenario::new(recovery, emulator.clone()).await;
        scenario.dispatch(emulator).await;
        scenario.publish(emulator).await;
        reads.push(scenario);
    }
    let indexes = culprit_evidence::analytical::indexes::ProjectionIndexes::new(reads[0].blobs.clone());
    let reader = culprit_store_adx::evidence::new(emulator.clone(), Arc::new(indexes)).unwrap();
    let ranges = std::array::from_fn(|read| &reads[read].range);
    assert_a_log_is_found_by_what_it_lacks(&reader, ranges).await;
}

async fn shared_resource_scopes(emulator: &Arc<Emulator>, catalog: &SchemaCatalog) {
    let mut sequence = 1_000;
    for kind in
        [SharedResourceKind::Instance, SharedResourceKind::Pool, SharedResourceKind::Cluster, SharedResourceKind::Node]
    {
        for namespace in ["native-namespace-a", "native-namespace-b"] {
            let (source, record) = crate::common::collector::shared_resource(kind, namespace);
            let scenario = Scenario::new(
                Recovery::capture("adx:test", catalog.digest(), source, vec![record], sequence),
                emulator.clone(),
            )
            .await;
            sequence += 1;
            scenario.dispatch(emulator).await;
            scenario.publish(emulator).await;
            assert_eq!(emulator.count("CulpritResourceSamplesV2Rows", &scenario.range, false).await, 1);
            let text = "declare query_parameters(c:string,s:string,d:string); CulpritResourceSamplesV2Rows(c,s,d,datetime(2019),datetime(2021)) | project ResourceKind, OwnsSubject=tobool(Metrics[0].describes_subject)";
            let columns = vec![
                Column { column_name: "ResourceKind".into(), column_type: "string".into() },
                Column { column_name: "OwnsSubject".into(), column_type: "bool".into() },
            ];
            assert_eq!(
                emulator.values(text.into(), scope(&scenario.range), columns).await,
                vec![vec![serde_json::to_value(kind).unwrap(), json!(true)]]
            );
        }
    }
}
