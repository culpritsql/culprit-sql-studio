use super::*;
use culprit_model::SharedResourceKind;
use culprit_model::{
    MeasurementScope, ObservationBounds, SourceState,
    error::SourceRefusal,
    plan::{DefinitionPayload, PayloadUnavailable},
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
    snapshot_options::SnapshotOptions,
    time::canonical_time,
    workload::{RuntimeDuration, RuntimeQuantile},
};
use culprit_mysql_knowledge::{
    ID,
    activity::MysqlActivityPoint,
    blocking_capture::BlockingCapture,
    catalog::Kind,
    frozen_capture::FrozenCapture,
    instance,
    lock_capture::{METADATA_INSTRUMENT_SQL, metadata_locks_not_listed},
    names,
    native_failures::error_log::MysqlErrorLogObservation,
    read_request::{BlockingRequest, CaptureSelection},
    reads::{Flavor, FrozenRows, InstanceRead, ReadRow, RowsFrame, capture::blocking::bounded_budget},
    session_memory::SessionMemoryObservation,
};
use culprit_protocol::{
    CollectionReadFields,
    activity::{
        ActivityBlockingStatus, ActivityFrame, ActivityPopulation, ActivityWaitOwner, AnswerPart,
        BlockingClosureStatus, MissingPart, MissingReason, PreviousRequest,
    },
    connection::ConnectionSpec,
    request_work::RequestOrigin,
};
use culprit_read::FrozenStream;

mod application_locks;
mod client_waits;
mod innodb_waits;
mod leading_texts;
mod left_behind;
mod live_plan;
mod lock_events;
mod long_queues;
mod own_sessions;
mod prepared;
mod same_name;
mod second_look;

pub(in crate::telemetry) fn fixture() -> crate::MysqlProvider {
    crate::MysqlProvider::new(&fixture_spec()).unwrap()
}

pub(in crate::telemetry) fn fixture_spec() -> ConnectionSpec {
    ConnectionSpec {
        engine: Some(ID),
        host: "127.0.0.1".into(),
        port: Some(std::env::var("CULPRIT_MYSQL_TEST_PORT").expect("use the owned MySQL fixture").parse().unwrap()),
        user: Some(std::env::var("CULPRIT_MYSQL_TEST_USER").unwrap_or("root".into())),
        password: Some(std::env::var("CULPRIT_MYSQL_TEST_PASSWORD").expect("use the owned MySQL fixture").into()),
        database: Some("culprit_smoke".into()),
        ..Default::default()
    }
}

/// The read takes 128 statements of a database. The other tests leave more than that in theirs.
const OF_RUNTIMES: &str = "culprit_runtimes";

async fn native_runtime_bins(admin: &mut mysql_async::Conn, digest: &str) -> Vec<(u64, u64, u64)> {
    use mysql_async::prelude::Queryable;
    admin
        .exec(
            "/* culprit */ SELECT BUCKET_TIMER_LOW,BUCKET_TIMER_HIGH,COUNT_BUCKET
         FROM performance_schema.events_statements_histogram_by_digest
         WHERE SCHEMA_NAME=CAST(? AS BINARY) AND DIGEST=? AND COUNT_BUCKET>0 ORDER BY BUCKET_NUMBER LIMIT 513",
            (OF_RUNTIMES, digest),
        )
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires the owned MySQL 8.0.31+ fixture"]
async fn runtime_distribution_source_preserves_real_native_populations_without_borrowing_counter_cohorts() {
    use mysql_async::prelude::Queryable;
    use std::time::Instant;

    const TABLE: &str = "culprit_runtime_distribution_probe";
    const CALLS: u64 = 12;
    let provider = fixture();
    let mut admin = provider.connector.connect(crate::connect::Scope::Database).await.unwrap();
    if provider.connector.flavor() != crate::connect::Flavor::Mysql
        || !culprit_model::version_at_least(provider.connector.version().unwrap(), [8, 0, 31])
    {
        eprintln!("runtime-distribution proof requires owned MySQL 8.0.31+; this fixture is not qualified");
        admin.disconnect().await.unwrap();
        return;
    }
    admin.query_drop("/* culprit */ SET SESSION TRANSACTION READ WRITE").await.unwrap();
    for sql in [format!("/* culprit */ CREATE DATABASE {OF_RUNTIMES}"), format!("USE {OF_RUNTIMES}")] {
        admin.query_drop(sql).await.unwrap();
    }
    let spec = ConnectionSpec { database: Some(OF_RUNTIMES.into()), ..fixture_spec() };
    let provider = crate::MysqlProvider::new(&spec).unwrap();
    let fixture_started = Instant::now();
    admin
        .query_drop(format!("/* culprit */ CREATE TABLE {TABLE}(id INT PRIMARY KEY, value INT NOT NULL)"))
        .await
        .unwrap();
    let values = (1..=64).map(|id| format!("({id},{})", id * 3)).collect::<Vec<_>>().join(",");
    admin.query_drop(format!("/* culprit */ INSERT INTO {TABLE} VALUES {values}")).await.unwrap();
    let setup_elapsed = fixture_started.elapsed();
    let workload_started = Instant::now();
    for _ in 0..CALLS {
        let value: Option<u64> =
            admin.query_first(format!("SELECT SUM(value) FROM {TABLE} WHERE id<=32")).await.unwrap();
        assert_eq!(value, Some(1584));
    }
    let workload_elapsed = workload_started.elapsed();

    let observer_started = Instant::now();
    let observed: Vec<(String, u64, Option<u64>, Option<u64>)> = admin
        .exec(
            "/* culprit */ SELECT DIGEST,COUNT_STAR,QUANTILE_95,QUANTILE_99
         FROM performance_schema.events_statements_summary_by_digest
         WHERE SCHEMA_NAME=CAST(? AS BINARY) AND DIGEST_TEXT LIKE ? AND DIGEST_TEXT LIKE 'SELECT%' LIMIT 2",
            (OF_RUNTIMES, format!("%{TABLE}%")),
        )
        .await
        .unwrap();
    assert_eq!(observed.len(), 1, "one synthetic statement digest");
    let (digest, calls, p95, p99) = &observed[0];
    assert_eq!(*calls, CALLS);
    assert!(p95.is_some() && p99.is_some());
    let native_bins = native_runtime_bins(&mut admin, digest).await;
    assert!(!native_bins.is_empty() && native_bins.len() <= 512);
    assert_eq!(native_bins.iter().map(|(_, _, count)| count).sum::<u64>(), CALLS);
    let before_observer_elapsed = observer_started.elapsed();

    let budget =
        CollectionBudget { page_rows: 1, ..runtime_distributions::bounded_budget(&CollectionBudget::default()) };
    let mut source = frozen_reader(&provider, CaptureSelection::RuntimeDistributions, &budget);
    assert_eq!(source.query_count(), 0, "construction performs no native work");
    let source_started = Instant::now();
    let FrozenCapture::RuntimeDistributions { observed_from, observed_until, points, coverage, .. } =
        source.observe().await.unwrap()
    else {
        panic!("typed runtime distribution")
    };
    let initial_queries = source.query_count();
    let mut buffer = FrozenStream::new(points);
    let mut cursor = None;
    let mut records = Vec::new();
    loop {
        let CollectionReadFields::Page { records: page, next_cursor } =
            buffer.page(cursor.as_deref(), &budget).unwrap()
        else {
            panic!("frozen native populations")
        };
        assert_eq!(source.query_count(), initial_queries, "paging must not query the source");
        assert!(page.len() <= 1);
        records.extend(page);
        cursor = next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert!(source.verify().await.unwrap());
    let observer_queries = source.query_count();
    let metrics = source.read_metrics().unwrap();
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    let source_elapsed = source_started.elapsed();

    let after_started = Instant::now();
    let after_bins = native_runtime_bins(&mut admin, digest).await;
    let after_summary: Option<(u64, Option<u64>, Option<u64>)> = admin
        .exec_first(
            "/* culprit */ SELECT COUNT_STAR,QUANTILE_95,QUANTILE_99
         FROM performance_schema.events_statements_summary_by_digest USE INDEX ()
         WHERE SCHEMA_NAME=CAST(? AS BINARY) AND DIGEST=?",
            (OF_RUNTIMES, digest),
        )
        .await
        .unwrap();
    let after_observer_elapsed = after_started.elapsed();
    admin.query_drop(format!("/* culprit */ DROP DATABASE {OF_RUNTIMES}")).await.unwrap();
    admin.disconnect().await.unwrap();
    assert_eq!(native_bins, after_bins, "only this owned statement is quiescent during the comparison");
    assert_eq!(after_summary, Some((*calls, *p95, *p99)));
    let bounds = ObservationBounds::new(&observed_from, &observed_until).unwrap();
    assert!(coverage.iter().all(|source| !source.complete_scope));
    let points = records.iter().filter(|point| point.identity.id == *digest).collect::<Vec<_>>();
    assert_eq!(points.len(), 2, "summary and histogram remain independent native points");
    for point in &points {
        assert_eq!(point.scope, MeasurementScope::Database);
        assert_eq!(point.identity.qualifiers.get("schema").map(String::as_str), Some(OF_RUNTIMES));
        assert!(bounds.contains(point.observed_at.as_str()));
        assert_eq!(point.reset, culprit_model::ResetMarker::Unknown);
    }
    let summary =
        points.iter().find(|point| point.distribution.source == native::runtime_distributions::SUMMARY).unwrap();
    let histogram =
        points.iter().find(|point| point.distribution.source == native::runtime_distributions::HISTOGRAM).unwrap();
    assert_eq!(summary.distribution.population.sample_count(), None);
    assert_ne!(summary.observed_at, histogram.observed_at, "each SELECT supplies its own native UTC clock");
    for (value, observed) in [
        (p95.unwrap(), summary.distribution.p95.as_ref().unwrap()),
        (p99.unwrap(), summary.distribution.p99.as_ref().unwrap()),
    ] {
        assert_eq!(
            observed,
            &RuntimeQuantile::HistogramUpperBound {
                lower: None,
                upper: RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(value) },
            }
        );
    }
    let captured_bins = histogram
        .distribution
        .histogram
        .iter()
        .map(|bin| {
            let (RuntimeDuration::Picoseconds { value: low }, RuntimeDuration::Picoseconds { value: high }) =
                (&bin.lower, &bin.upper)
            else {
                panic!("exact native picoseconds")
            };
            (low.get(), high.get(), bin.samples.get())
        })
        .collect::<Vec<_>>();
    assert_eq!(captured_bins, native_bins);
    assert_eq!(histogram.distribution.population.sample_count(), Some(CALLS));
    eprintln!(
        "runtime-distribution proof fixture_rows=64 fixture_calls={CALLS} setup_ms={:.3} workload_ms={:.3} independent_before_ms={:.3} independent_after_ms={:.3} source_ms={:.3} source_queries={observer_queries} native_bins={} owned_templates={}; bounded local evidence is not production work-cost qualification",
        setup_elapsed.as_secs_f64() * 1000.0,
        workload_elapsed.as_secs_f64() * 1000.0,
        before_observer_elapsed.as_secs_f64() * 1000.0,
        after_observer_elapsed.as_secs_f64() * 1000.0,
        source_elapsed.as_secs_f64() * 1000.0,
        native_bins.len(),
        metrics.templates.len()
    );
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn routine_namespaces_and_index_visibility_are_shared_with_scans() {
    use mysql_async::prelude::Queryable;
    let provider = fixture();
    let mut admin = provider.connector.connect(crate::connect::Scope::Database).await.unwrap();
    admin.query_drop("/* culprit */ SET SESSION TRANSACTION READ WRITE").await.unwrap();
    admin.query_drop("/* culprit */ CREATE PROCEDURE culprit_namespace_probe() SELECT 1").await.unwrap();
    admin
        .query_drop("/* culprit */ CREATE FUNCTION culprit_namespace_probe() RETURNS INT DETERMINISTIC NO SQL RETURN 1")
        .await
        .unwrap();
    let (_, _, records) = capture(&provider, MysqlSnapshotKind::Catalog(Kind::Objects)).await;
    let identities: std::collections::BTreeSet<_> = records
        .iter()
        .filter_map(|record| match &record.record {
            MysqlSnapshotRow::Catalog(_, row)
                if row.catalog().properties.get("name").is_some_and(|name| name == "culprit_namespace_probe") =>
            {
                Some(row.catalog().identity.id.clone())
            }
            _ => None,
        })
        .collect();
    admin.query_drop("/* culprit */ DROP PROCEDURE culprit_namespace_probe").await.unwrap();
    admin.query_drop("/* culprit */ DROP FUNCTION culprit_namespace_probe").await.unwrap();
    assert_eq!(identities.len(), 2, "procedures and functions have independent native namespaces");

    let version = provider.connector.version().unwrap();
    let hidden = match provider.connector.flavor() {
        crate::connect::Flavor::Mysql if culprit_model::version_at_least(version, [8, 0, 0]) => Some("INVISIBLE"),
        crate::connect::Flavor::Mariadb if culprit_model::version_at_least(version, [10, 6, 0]) => Some("IGNORED"),
        _ => None,
    };
    if let Some(hidden) = hidden {
        // A table of its own. If a test before this one failed, its statement can still read `smoke_rows`, and an index of
        // that table would have to wait for it.
        for sql in [
            "DROP TABLE IF EXISTS culprit_visibility_rows".to_owned(),
            "CREATE TABLE culprit_visibility_rows(value INT)".to_owned(),
            format!("CREATE INDEX culprit_visibility_probe ON culprit_visibility_rows(value) {hidden}"),
        ] {
            admin.query_drop(format!("/* culprit */ {sql}")).await.unwrap();
        }
        let (_, _, records) = capture(&provider, MysqlSnapshotKind::Catalog(Kind::Indexes)).await;
        let exported = records.iter().any(|record| {
            matches!(&record.record, MysqlSnapshotRow::Catalog(_, row)
                if row.catalog().properties.get("index_name").is_some_and(|name| name == "culprit_visibility_probe")
                    && row.catalog().properties.get("visible").is_some_and(|visible| visible == "NO"))
        });
        let snapshot = provider
            .acquire("visibility", &SnapshotOptions { plans: 0, ..Default::default() }, |_, _| {
                unreachable!("this visibility fixture does not select native failures")
            })
            .await
            .unwrap();
        admin.query_drop("/* culprit */ DROP TABLE culprit_visibility_rows").await.unwrap();
        assert!(exported, "the native collector must preserve hidden/ignored state");
        assert!(
            snapshot
                .base()
                .fields()
                .indexes
                .iter()
                .any(|index| index.name == "culprit_visibility_probe" && index.is_disabled)
        );
    }
    admin.disconnect().await.unwrap();
}

/// Whether this is MySQL, and at least that release. MariaDB counts its own.
fn is_mysql_since(version: &str, release: [u32; 3]) -> bool {
    !version.contains("MariaDB") && culprit_model::version_at_least(version, release)
}

fn frozen_reader(
    provider: &crate::MysqlProvider,
    selection: CaptureSelection,
    budget: &CollectionBudget,
) -> FrozenReader {
    let MysqlNativeSource::Frozen(reader) = provider.open_capture(selection, budget).unwrap() else {
        panic!("native frozen reader")
    };
    reader
}

/// Why the poll shows nobody.
pub(in crate::telemetry) async fn refused_activity(provider: &crate::MysqlProvider) -> culprit_model::Error {
    let budget = activity::bounded_budget(&CollectionBudget::default());
    let mut reader = frozen_reader(provider, CaptureSelection::Activity, &budget);
    let refused = reader.observe().await.err().expect("the poll is refused");
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    refused
}

async fn read_frozen(reader: &mut FrozenReader) -> FrozenCapture {
    let frame = reader.observe().await.unwrap();
    assert!(reader.verify().await.unwrap());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    frame
}

async fn capture(
    provider: &crate::MysqlProvider,
    dataset: MysqlSnapshotKind,
) -> (MysqlPagedHeader, SnapshotRecheck<MysqlSettingsFrame>, Vec<SnapshotRecord<MysqlSnapshotRow>>) {
    let budget = CollectionBudget { page_rows: 2, ..Default::default() };
    let MysqlNativeSource::Paged(mut reader) =
        provider.open_capture(CaptureSelection::Paged(dataset), &budget).unwrap()
    else {
        panic!("native snapshot reader")
    };
    let initial = reader.describe().await.unwrap();
    reader.begin().await.unwrap();
    let mut records = vec![];
    loop {
        let batch = reader.next_batch().await.unwrap();
        assert!(batch.rows.len() <= budget.page_rows as usize);
        records.extend(batch.rows);
        if batch.complete {
            break;
        }
    }
    let complete = reader.recheck().await.unwrap();
    assert!(complete.unchanged);
    assert!(ObservationBounds::new(initial.observed_from(), &complete.observed_until).is_some());
    assert_eq!(
        initial.sources().collect::<std::collections::BTreeSet<_>>(),
        complete.scopes.iter().map(SnapshotScope::source).collect()
    );
    assert_eq!(initial.database().engine, ID);
    assert!(records.iter().all(|row| {
        complete
            .scopes
            .iter()
            .any(|scope| matches!(scope, SnapshotScope::Available { source, .. } if source == &row.source))
    }));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    (initial, complete, records)
}
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn every_native_snapshot_preserves_membership_counts_scope_and_native_units() {
    let provider = fixture();
    use MysqlSnapshotKind::{
        Catalog, Cleanup, Operational, Replication, Settings, StatementCounters, StatementDefinitions,
    };
    for (dataset, rows_required) in [
        (Settings, true),
        (StatementCounters, true),
        (StatementDefinitions, true),
        (Operational, true),
        (Cleanup, false),
        (Replication, false),
        (Catalog(Kind::Tables), true),
        (Catalog(Kind::Indexes), true),
        (Catalog(Kind::Columns), true),
        (Catalog(Kind::ForeignKeys), false),
        (Catalog(Kind::Checks), false),
        (Catalog(Kind::Objects), false),
        (Catalog(Kind::Triggers), false),
        (Catalog(Kind::Partitions), false),
        (Catalog(Kind::Statistics), false),
        (Catalog(Kind::Sequences), false),
    ] {
        let (_, description, records) = capture(&provider, dataset).await;
        assert!(
            description
                .scopes
                .iter()
                .all(|scope| { scope.is_whole() || matches!(scope, SnapshotScope::NotApplicable { .. }) })
        );
        assert!(records.iter().all(|row| row.complete_scope));
        assert!(!rows_required || !records.is_empty());
        for record in records {
            let MysqlSnapshotRow::StatementCounters(block) = record.record else { continue };
            for sample in block.samples {
                assert!(sample.totals.iter().all(|metric| matches!(metric.total, MeasurementValue::Integer(_))));
                assert!(
                    sample.totals.iter().any(|metric| metric.key == RuntimeMetricKey::Duration
                        && metric.unit == RuntimeMetricUnit::Picoseconds)
                );
            }
        }
    }
}

pub(in crate::telemetry) async fn activity(
    provider: &crate::MysqlProvider,
) -> (Box<ActivityFrame<MysqlActivityPoint>>, ClientReadMetrics) {
    let budget = activity::bounded_budget(&CollectionBudget::default());
    let mut reader = frozen_reader(provider, CaptureSelection::Activity, &budget);
    let FrozenCapture::Activity(frame) = read_frozen(&mut reader).await else { panic!("native activity") };
    (frame, reader.read_metrics().unwrap())
}

/// The question that an incident asks about a request of the poll.
fn question(frame: &ActivityFrame<MysqlActivityPoint>, asked: &MysqlActivityPoint) -> BlockingRequest {
    let origin = RequestOrigin {
        target: &frame.context.target,
        partition: &frame.context.partition,
        database_writable: frame.context.database_writable,
        observed_at: &frame.snapshot.at,
        actor: &asked.key,
        statement_identity: asked.statement_identity.as_ref(),
        code: None,
    };
    BlockingRequest::from_origin(culprit_mysql_knowledge::activity::SOURCE, origin, None).unwrap()
}

async fn follow_up(
    provider: &crate::MysqlProvider,
    frame: &ActivityFrame<MysqlActivityPoint>,
    asked: &MysqlActivityPoint,
) -> culprit_model::Result<Box<BlockingCapture>> {
    let selection = CaptureSelection::Blocking(Box::new(question(frame, asked)));
    let mut reader = frozen_reader(provider, selection, &bounded_budget(&CollectionBudget::default()));
    let began = std::time::Instant::now();
    let frame = reader.observe().await;
    eprintln!("the question about a lock: {} statements in {:?}", reader.query_count(), began.elapsed());
    assert_eq!(reader.verify().await.unwrap(), frame.is_ok());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let FrozenCapture::Blocking(answer) = frame? else { panic!("native blocking capture") };
    Ok(answer)
}

/// The follow-up has everybody's text, and of the idle one that holds the row also when its last statement ran.
fn assert_names_the_idle_owner(answer: &BlockingCapture, waiter: &MysqlActivityPoint, owner: &str) {
    assert_eq!((answer.closure.status, answer.missing.as_slice()), (BlockingClosureStatus::Observed, [].as_slice()));
    let of = |id: &str| answer.frame.rows.iter().find(|row| row.key.session.id == id).expect("both sessions");
    let text = |text: &DefinitionPayload| match text {
        DefinitionPayload::Available { text, .. } => text.to_uppercase(),
        DefinitionPayload::Unavailable { reason } => panic!("{reason:?}"),
    };
    let waiting = of(&waiter.key.session.id);
    assert!(text(&waiting.statement).starts_with("CALL CULPRIT_OUTER"), "{:?}", waiting.statement);
    let owner = of(owner);
    let Some(PreviousRequest::Statement { text: last }) = &owner.previous else { panic!("its last statement") };
    assert!(text(last).starts_with("UPDATE SMOKE_ROWS SET VALUE"), "{last:?}");
    let (began, took) = (owner.last_request_age_ms.unwrap(), owner.session_context.last_statement_ms.unwrap());
    assert!((1_000..60_000).contains(&began.get()) && took.get() <= began.get(), "{began:?} {took:?}");
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn healthy_activity_skips_lock_detail_and_sql_and_process_epoch_survives_second_boundaries() {
    let provider = fixture();
    let (first, metrics) = activity(&provider).await;
    assert!(first.rows.is_empty());
    let frame = &first.snapshot;
    assert_eq!(frame.population, ActivityPopulation::DefaultDatabaseConnections);
    assert!(frame.coverage.complete_scope);
    for metric in metrics.templates {
        if let DefinitionPayload::Available { text, .. } = metric.statement {
            let text = text.to_lowercase();
            assert!(!text.contains("data_lock") && !text.contains("innodb_lock") && !text.contains("sql_text"));
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (second, _) = activity(&provider).await;
    assert_eq!(first.snapshot.epoch, second.snapshot.epoch);
}

/// InnoDB opens a second transaction for a session that builds an index, and the poll refused itself for as long as that ran.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_session_that_builds_an_index_is_in_every_poll_once() {
    use culprit_mysql_knowledge::reads::innodb_copy::WAITS_AT_MOST;
    use mysql_async::prelude::Queryable;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let provider = fixture();
    let mut builder = provider.connector.connect_unconfigured().await.unwrap();
    for sql in [
        "USE culprit_smoke",
        "DROP TABLE IF EXISTS culprit_index_build",
        "CREATE TABLE culprit_index_build(id INT AUTO_INCREMENT PRIMARY KEY, value INT, padding CHAR(60))",
        "INSERT INTO culprit_index_build(value, padding) VALUES (1, REPEAT('x', 60))",
    ] {
        builder.query_drop(sql).await.unwrap();
    }
    for _ in 0..17 {
        let doubled = "INSERT INTO culprit_index_build(value, padding) SELECT value, padding FROM culprit_index_build";
        builder.query_drop(doubled).await.unwrap();
    }
    let id = builder.id().to_string();
    let met = Arc::new(AtomicUsize::new(0));
    let polls_met = met.clone();
    let building = tokio::spawn(async move {
        // A busy computer can take longer for a poll than for a build, so it goes on until some polls have met one.
        for _ in 0..200 {
            builder.query_drop("CREATE INDEX by_value ON culprit_index_build(value)").await.unwrap();
            builder.query_drop("DROP INDEX by_value ON culprit_index_build").await.unwrap();
            if polls_met.load(Ordering::Relaxed) >= 3 {
                break;
            }
        }
        builder.query_drop("DROP TABLE culprit_index_build").await.unwrap();
        builder.disconnect().await.unwrap();
    });
    while !building.is_finished() {
        // Polling in a tight loop keeps the same InnoDB transaction list, even if a build has started since.
        assert!(provider.connector.innodb_copy.until_renewed(WAITS_AT_MOST).await);
        let (frame, _) = activity(&provider).await;
        let listed: Vec<_> = frame.rows.iter().filter(|row| row.key.session.id == id).collect();
        assert!(listed.len() <= 1, "the same session {} times", listed.len());
        met.fetch_add(listed.iter().filter(|row| row.open_transactions == Some(1)).count(), Ordering::Relaxed);
    }
    building.await.unwrap();
    assert!(met.load(Ordering::Relaxed) > 0, "no poll met the build");
}

/// Who has a table or the whole server, who else reads the table, who waits first, and the request that Culprit is asked
/// about. `before` is what the first one in the queue did when nobody stopped it.
pub(in crate::telemetry) struct LockScene {
    holder: &'static [&'static str],
    bystander: bool,
    before: &'static [&'static str],
    first: Option<&'static str>,
    request: &'static str,
}

impl LockScene {
    pub(in crate::telemetry) async fn connect(provider: &crate::MysqlProvider) -> mysql_async::Conn {
        use mysql_async::prelude::Queryable;
        let mut session = provider.connector.connect_unconfigured().await.unwrap();
        session.query_drop("USE culprit_smoke").await.unwrap();
        session
    }

    /// Whether the server lists its table locks, and what it did before. MariaDB and MySQL 5.7 do it only when somebody
    /// turns it on.
    pub(in crate::telemetry) async fn list_locks(admin: &mut mysql_async::Conn, on: bool) -> bool {
        use mysql_async::prelude::Queryable;
        let before: Option<String> = admin.query_first(METADATA_INSTRUMENT_SQL).await.unwrap();
        let wanted = if on { "YES" } else { "NO" };
        let sql = "UPDATE performance_schema.setup_instruments SET ENABLED=? WHERE NAME='wait/lock/metadata/sql/mdl'";
        admin.exec_drop(sql, (wanted,)).await.unwrap();
        before.as_deref() == Some("YES")
    }

    /// The question about the request, once a poll sees it waiting.
    pub(in crate::telemetry) async fn asked(
        provider: &crate::MysqlProvider,
        id: &str,
    ) -> culprit_model::Result<Box<BlockingCapture>> {
        for _ in 0..100 {
            let (frame, _) = activity(provider).await;
            let waits = |row: &&MysqlActivityPoint| row.key.session.id == id && row.waiting_on_lock == Some(true);
            if let Some(request) = frame.rows.iter().find(waits) {
                return follow_up(provider, &frame, request).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("no poll saw the request waiting")
    }

    async fn check(&self, provider: &crate::MysqlProvider) {
        use mysql_async::prelude::Queryable;
        const READ: &str = "SELECT value FROM culprit_table_locks WHERE id=1";
        let mut bystander = Self::connect(provider).await;
        if self.bystander {
            bystander.query_drop("BEGIN").await.unwrap();
            bystander.query_drop(READ).await.unwrap();
        }
        let mut waiting = Vec::new();
        if let Some(sql) = self.first {
            let mut first = Self::connect(provider).await;
            for sql in self.before {
                first.query_drop(*sql).await.unwrap();
            }
            waiting.push((first, sql));
        }
        waiting.push((Self::connect(provider).await, self.request));
        let mut holder = Self::connect(provider).await;
        for sql in self.holder {
            holder.query_drop(*sql).await.unwrap();
        }
        let mut in_front = holder.id().to_string();
        let (mut queue, mut running) = (Vec::new(), Vec::new());
        for (mut session, sql) in waiting {
            let id = session.id().to_string();
            queue.push((id.clone(), std::mem::replace(&mut in_front, id.clone())));
            let waiting = tokio::spawn(async move {
                session.query_drop(sql).await.unwrap();
                session.disconnect().await.unwrap();
            });
            let answer = Self::asked(provider, &id).await.unwrap();
            let scene = format!("{:?}, then {:?} {:?}, then {}", self.holder, self.before, self.first, self.request);
            let status = (answer.closure.status, answer.missing.as_slice());
            assert_eq!(status, (BlockingClosureStatus::Observed, [].as_slice()), "{scene}");
            assert_eq!(answer.frame.rows.len(), queue.len() + 1, "{scene}: nobody else is in the way");
            for (waits, front) in &queue {
                let row =
                    answer.frame.rows.iter().find(|row| row.key.session.id == *waits).expect("everybody who waits");
                let owners: Vec<_> = row.wait.iter().flat_map(|wait| &wait.owners).collect();
                let [ActivityWaitOwner::Session { id, .. }] = owners.as_slice() else { panic!("{scene}: {owners:?}") };
                assert_eq!(id, front, "{scene}");
            }
            let live = provider.live().await.unwrap();
            for (waits, front) in &queue {
                let row = live.sessions.iter().find(|row| row.id == *waits).expect("everybody who waits");
                assert_eq!(row.blocked_by.as_ref(), Some(front), "{scene}: live");
            }
            running.push(waiting);
        }
        holder.disconnect().await.unwrap();
        bystander.disconnect().await.unwrap();
        for waiting in running {
            waiting.await.unwrap();
        }
    }
}

/// Only an exclusive lock was ever named, so a table that a backup or an open transaction kept had no culprit. Neither had
/// anybody who waited for a lock on the whole server.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn whoever_keeps_others_from_a_table_or_from_all_of_them_is_named_with_the_queue_behind_it() {
    use mysql_async::prelude::Queryable;
    const UPDATE: &str = "UPDATE culprit_table_locks SET value=value+1 WHERE id=1";
    const SELECT: &str = "SELECT value FROM culprit_table_locks WHERE id=1";
    const ALTER: &str = "ALTER TABLE culprit_table_locks COMMENT='waited'";
    const LOCK_READ: &str = "LOCK TABLES culprit_table_locks READ";
    const LOCK_WRITE: &str = "LOCK TABLES culprit_table_locks WRITE";
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    let listed = LockScene::list_locks(&mut admin, true).await;
    for sql in [
        "DROP TABLE IF EXISTS culprit_table_locks",
        "CREATE TABLE culprit_table_locks(id INT PRIMARY KEY, value INT)",
        "INSERT INTO culprit_table_locks VALUES (1, 1), (2, 2)",
    ] {
        admin.query_drop(sql).await.unwrap();
    }
    let dump = &["LOCK TABLES culprit_table_locks READ LOCAL", "SELECT value FROM culprit_table_locks"];
    for (holder, bystander, first, request) in [
        (&[LOCK_READ] as &[_], true, None, UPDATE),
        // This is what mysqldump does.
        (dump, true, None, UPDATE),
        (&["FLUSH TABLES culprit_table_locks FOR EXPORT"], true, None, UPDATE),
        (&["FLUSH TABLES culprit_table_locks WITH READ LOCK"], false, None, UPDATE),
        (&[LOCK_WRITE], false, None, SELECT),
        (&[LOCK_WRITE], false, None, UPDATE),
        (&["BEGIN", UPDATE], true, None, LOCK_READ),
        (&["BEGIN", SELECT], false, None, LOCK_WRITE),
        (&["BEGIN", SELECT], false, Some(ALTER), SELECT),
        (&["BEGIN", UPDATE], false, Some(ALTER), UPDATE),
        (&[LOCK_READ], false, Some(UPDATE), LOCK_READ),
        // Anybody can mark a session as Culprit's own. That hides nobody.
        (&["SET @culprit_session=1", LOCK_READ], false, None, UPDATE),
    ] {
        LockScene { holder, bystander, before: &[], first, request }.check(&provider).await;
    }
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    let backup: &[&str] = if version.contains("MariaDB") {
        &["BACKUP STAGE START", "BACKUP STAGE FLUSH", "BACKUP STAGE BLOCK_DDL"]
    } else {
        &["LOCK INSTANCE FOR BACKUP"]
    };
    const STOP_WRITES: &[&str] = &["FLUSH TABLES WITH READ LOCK"];
    let mut server = vec![
        (STOP_WRITES, &[] as &[_], None, UPDATE),
        (STOP_WRITES, &[], None, ALTER),
        // Whoever waits for the table of a transaction waits for the backup that stops its COMMIT.
        (STOP_WRITES, &["BEGIN", UPDATE], Some("COMMIT"), LOCK_READ),
    ];
    if !version.starts_with("5.7") {
        server.push((backup, &[], None, ALTER));
    }
    for (holder, before, first, request) in server {
        LockScene { holder, bystander: true, before, first, request }.check(&provider).await;
    }
    admin.query_drop("DROP TABLE culprit_table_locks").await.unwrap();
    LockScene::list_locks(&mut admin, listed).await;
    admin.disconnect().await.unwrap();
}

/// MariaDB and MySQL 5.7 list these locks only when somebody turns it on, so there the answer says what to turn on. The
/// server never adds a lock to its list that somebody took before.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_lock_from_before_the_server_listed_them_is_said_to_be_missing_and_nobody_is_blamed_for_it() {
    use mysql_async::prelude::Queryable;
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    let mut holder = LockScene::connect(&provider).await;
    let mut waiter = LockScene::connect(&provider).await;
    admin.query_drop("CREATE TABLE IF NOT EXISTS culprit_early_lock(id INT PRIMARY KEY)").await.unwrap();
    let listed = LockScene::list_locks(&mut admin, false).await;
    holder.query_drop("LOCK TABLES culprit_early_lock READ").await.unwrap();
    let id = waiter.id().to_string();
    let waiting = tokio::spawn(async move {
        waiter.query_drop("DELETE FROM culprit_early_lock").await.unwrap();
        waiter.disconnect().await.unwrap();
    });
    let not_listed = LockScene::asked(&provider, &id).await;
    let live_not_listed = provider.live().await.unwrap();
    // The answer says how to switch the list on, and that works.
    let SourceRefusal::SwitchedOff { switch_on: Some(switch_on), .. } = metadata_locks_not_listed() else {
        panic!("the answer has to say how")
    };
    admin.query_drop(switch_on.at_once().expect("no restart is needed")).await.unwrap();
    let answer = LockScene::asked(&provider, &id).await;
    let live = provider.live().await.unwrap();
    holder.disconnect().await.unwrap();
    waiting.await.unwrap();
    admin.query_drop("DROP TABLE culprit_early_lock").await.unwrap();
    LockScene::list_locks(&mut admin, listed).await;
    admin.disconnect().await.unwrap();

    let refused = not_listed.err().expect("without the list nobody can say who has the table");
    assert_eq!(refused.diagnostic().and_then(|cause| cause.refusal.clone()), Some(metadata_locks_not_listed()));
    let how = metadata_locks_not_listed().message().render();
    let says_how = |live: &crate::LiveReply| live.notes.iter().any(|note| note.as_str().contains(&how));
    assert_eq!((says_how(&live_not_listed), says_how(&live)), (true, false), "the live view says it in the same words");
    let answer = answer.unwrap();
    assert_eq!(answer.missing, [MissingPart { part: AnswerPart::Locks, reason: MissingReason::UnlistedHolder }]);
    assert_eq!(answer.frame.rows.len(), 1, "nobody else is named");
    for live in [live_not_listed, live] {
        let waiter = live.sessions.iter().find(|row| row.id == id).expect("the request that waits");
        assert_eq!((waiter.waiting_on_lock, waiter.blocked_by.as_ref()), (Some(true), None));
    }
}

/// The `FLUSH` waits for whoever has the table open, and so does everybody who comes later. MariaDB lets them all go on.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn whoever_has_a_flushed_table_open_is_named_and_not_the_flush() {
    use mysql_async::prelude::Queryable;
    const READ: &str = "SELECT COUNT(*) FROM culprit_flushed";
    let provider = fixture();
    let mut admin = LockScene::connect(&provider).await;
    let version: String = admin.query_first("SELECT VERSION()").await.unwrap().unwrap();
    if version.contains("MariaDB") {
        return;
    }
    let listed = LockScene::list_locks(&mut admin, true).await;
    for sql in
        ["CREATE TABLE IF NOT EXISTS culprit_flushed(id INT PRIMARY KEY)", "REPLACE INTO culprit_flushed VALUES (1)"]
    {
        admin.query_drop(sql).await.unwrap();
    }
    for flush in ["FLUSH TABLES", "FLUSH TABLES WITH READ LOCK", "FLUSH TABLES culprit_flushed"] {
        let mut holder = LockScene::connect(&provider).await;
        holder.query_drop("LOCK TABLES culprit_flushed READ").await.unwrap();
        // It read the table and has closed it again.
        let mut bystander = LockScene::connect(&provider).await;
        bystander.query_drop("BEGIN").await.unwrap();
        bystander.query_drop(READ).await.unwrap();
        let expected = holder.id().to_string();
        let mut running = Vec::new();
        for sql in [flush, READ] {
            let mut session = LockScene::connect(&provider).await;
            let id = session.id().to_string();
            running.push(tokio::spawn(async move {
                session.query_drop(sql).await.unwrap();
                session.disconnect().await.unwrap();
            }));
            let answer = LockScene::asked(&provider, &id).await.unwrap();
            let status = (answer.closure.status, answer.missing.as_slice());
            assert_eq!(status, (BlockingClosureStatus::Observed, [].as_slice()), "{flush}: {sql}");
            let row = answer.frame.rows.iter().find(|row| row.key.session.id == id).expect("whoever waits");
            let owners: Vec<_> = row.wait.iter().flat_map(|wait| &wait.owners).collect();
            let [ActivityWaitOwner::Session { id: owner, .. }] = owners.as_slice() else {
                panic!("{flush}: {sql}: {owners:?}")
            };
            assert_eq!(*owner, expected, "{flush}: {sql}");
            assert_eq!(answer.frame.rows.len(), 2, "{flush}: {sql}: nobody else is in the way");
            let live = provider.live().await.unwrap();
            let row = live.sessions.iter().find(|row| row.id == id).expect("whoever waits");
            assert_eq!(row.blocked_by.as_ref(), Some(&expected), "{flush}: {sql}: live");
        }
        holder.disconnect().await.unwrap();
        bystander.disconnect().await.unwrap();
        for waiting in running {
            waiting.await.unwrap();
        }
    }
    admin.query_drop("DROP TABLE culprit_flushed").await.unwrap();
    LockScene::list_locks(&mut admin, listed).await;
    admin.disconnect().await.unwrap();
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn the_poll_sees_who_waits_for_a_row_and_who_has_it() {
    use mysql_async::prelude::Queryable;
    let provider = fixture();
    let mut owner = provider.connector.connect_unconfigured().await.unwrap();
    owner.query_drop("USE culprit_smoke").await.unwrap();
    owner.query_drop("START TRANSACTION").await.unwrap();
    owner.query_drop("UPDATE smoke_rows SET value=value+1 WHERE id=1").await.unwrap();
    let owner_id = owner.id().to_string();
    let mut waiter = provider.connector.connect_unconfigured().await.unwrap();
    waiter.query_drop("USE culprit_smoke").await.unwrap();
    waiter.query_drop("SET SESSION innodb_lock_wait_timeout=8").await.unwrap();
    // Two procedures deep, the server lists three statements of this session that all still run.
    for (name, body) in [("inner", "UPDATE smoke_rows SET value=value+1 WHERE id=1"), ("outer", "CALL culprit_inner()")]
    {
        waiter.query_drop(format!("DROP PROCEDURE IF EXISTS culprit_{name}")).await.unwrap();
        waiter.query_drop(format!("CREATE PROCEDURE culprit_{name}() {body}")).await.unwrap();
    }
    let waiter_id = waiter.id().to_string();
    let blocked = tokio::spawn(async move {
        let result = waiter.query_drop("CALL culprit_outer()").await;
        for name in ["inner", "outer"] {
            let _ = waiter.query_drop(format!("DROP PROCEDURE culprit_{name}")).await;
        }
        let _ = waiter.disconnect().await;
        result
    });
    let mut observer = provider.connector.connect_unconfigured().await.unwrap();
    until_innodb_lists(&mut observer, &format!("trx_state='LOCK WAIT' AND trx_mysql_thread_id={waiter_id}")).await;
    observer.disconnect().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1050)).await;
    let (frame, _) = activity(&provider).await;
    let live = provider.live().await.unwrap();
    let asked = frame.rows.iter().find(|row| row.key.session.id == waiter_id).expect("the blocked request");
    let answer = follow_up(&provider, &frame, asked).await.unwrap();
    owner.query_drop("ROLLBACK").await.unwrap();
    let _ = owner.disconnect().await;
    blocked.await.unwrap().unwrap();
    assert!(frame.snapshot.coverage.complete_scope);
    let waiting = frame.rows.iter().filter(|row| row.waiting_on_lock == Some(true)).count();
    let running = frame.rows.iter().filter(|row| row.key.request.is_some()).count();
    let left_open = frame.rows.iter().filter(|row| row.idle && row.open_transactions == Some(1)).count();
    let counted = frame.snapshot.counted;
    assert_eq!(counted.waiting_for_lock, Some(waiting as u32), "the server counts the same waits");
    assert_eq!(counted.running, Some(running as u32), "and the same requests");
    assert_eq!(
        counted.idle_in_transaction,
        Some(left_open as u32),
        "and the same transactions that somebody left open"
    );
    assert!(left_open >= 1, "the owner runs nothing");
    let waiters: Vec<_> = frame.rows.iter().filter(|row| row.key.session.id == waiter_id).collect();
    let [waiter] = waiters.as_slice() else { panic!("the blocked request once, not {} times", waiters.len()) };
    assert_names_the_idle_owner(&answer, waiter, &owner_id);
    assert!(waiter.key.request.is_some());
    assert!(waiter.statement_identity.is_some());
    assert_eq!(waiter.blocking_status, ActivityBlockingStatus::Known);
    assert_eq!(waiter.waiting_on_lock, Some(true));
    let wait = waiter.wait.as_ref().unwrap();
    assert_eq!(wait.native_type.as_deref(), Some("LOCK WAIT"));
    assert!(wait.elapsed_ms.is_some_and(|elapsed| elapsed.get() < 8_000), "{:?}", wait.elapsed_ms);
    let [ActivityWaitOwner::Session { id, generation }] = wait.owners.as_slice() else { panic!("{:?}", wait.owners) };
    assert_eq!(*id, owner_id, "the poll asks last who has the row");
    let has_it = frame.rows.iter().find(|row| row.key.session.id == owner_id).unwrap();
    assert_eq!(generation.as_deref(), Some(has_it.key.session.generation.as_str()));
    assert_eq!(wait.identified_resources.len(), 1, "whoever waits for the same row belongs together");
    let live_waiter = live.sessions.iter().find(|row| row.id == waiter_id).unwrap();
    assert_eq!(live_waiter.waiting_on_lock, Some(true));
    assert!(live_waiter.wait_ms.is_some_and(|elapsed| elapsed < 8_000.0), "{:?}", live_waiter.wait_ms);
    assert_eq!(live_waiter.blocked_by.as_deref(), Some(owner_id.as_str()));
    assert!(
        live_waiter.wait_resources.as_ref().is_some_and(|resources| !resources.is_empty()),
        "the existing separate Live path still collects native row-lock evidence"
    );
    let owner = frame
        .rows
        .iter()
        .find(|row| row.idle && row.key.session.id == owner_id)
        .expect("the idle session that holds the row");
    assert_eq!(owner.open_transactions, Some(1));
    assert!(owner.key.transaction.is_some());
    assert!(
        owner.transaction_age_ms.is_some_and(|age| (1..60_000).contains(&age.get())),
        "{:?}",
        owner.transaction_age_ms
    );
    assert!(owner.previous.is_none(), "a poll doesn't read any statement");
    for original in [owner, *waiter] {
        let native = &original.session_context;
        assert_eq!(native.default_database.as_deref(), Some("culprit_smoke"));
        assert_eq!(native.thread_type.as_deref(), Some("FOREGROUND"));
        assert!(native.is_client_thread(original.command.as_deref()));
    }
    assert!(matches!(waiter.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }));
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn latest_deadlock_buffer_keeps_stable_native_evidence_without_claiming_full_history() {
    use mysql_async::prelude::Queryable;
    let provider = fixture();
    let mut first = provider.connector.connect_unconfigured().await.unwrap();
    let mut second = provider.connector.connect_unconfigured().await.unwrap();
    for conn in [&mut first, &mut second] {
        conn.query_drop("USE culprit_smoke").await.unwrap();
        conn.query_drop("SET innodb_lock_wait_timeout=5").await.unwrap();
        conn.query_drop("START TRANSACTION").await.unwrap();
    }
    first.query_drop("UPDATE smoke_rows SET value=value+1 WHERE id=1").await.unwrap();
    second.query_drop("UPDATE smoke_rows SET value=value+1 WHERE id=2").await.unwrap();
    let pending = tokio::spawn(async move {
        let result = first.query_drop("UPDATE smoke_rows SET value=value+1 WHERE id=2").await;
        first.query_drop("ROLLBACK").await.unwrap();
        first.disconnect().await.unwrap();
        result
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let second_result = second.query_drop("UPDATE smoke_rows SET value=value+1 WHERE id=1").await;
    second.query_drop("ROLLBACK").await.unwrap();
    second.disconnect().await.unwrap();
    let first_result = pending.await.unwrap();
    assert!(first_result.is_err() || second_result.is_err(), "the owned fixture did not create a deadlock");
    let mut clock = ReadSession::application(provider.connector.clone(), Scope::Server);
    use crate::read::QueryRead;
    let bounds = clock
        .read(
            "SELECT DATE_FORMAT(UTC_TIMESTAMP(6)-INTERVAL 1 HOUR,'%Y-%m-%dT%H:%i:%s.%fZ') AS from_time,
        DATE_FORMAT(UTC_TIMESTAMP(6),'%Y-%m-%dT%H:%i:%s.%fZ') AS until_time",
            vec![],
            1,
        )
        .await
        .unwrap();
    let from = native::text(&bounds[0], "from_time").unwrap();
    let until = native::text(&bounds[0], "until_time").unwrap();
    assert_eq!(clock.close().await, SourceShutdown::Quiescent);
    let mut positions = vec![];
    for _ in 0..2 {
        let mut reader = frozen_reader(
            &provider,
            CaptureSelection::DeadlockHistory { from: from.clone(), until: until.clone() },
            &events::bounded_budget(&CollectionBudget::default()),
        );
        let FrozenCapture::Deadlocks { history, events, .. } = read_frozen(&mut reader).await else {
            panic!("native deadlock history")
        };
        assert!(!history.history_complete && history.retained_from.is_none());
        let [event] = events.as_slice() else { panic!("one native deadlock") };
        assert!(event.is_valid());
        assert!(event.processes.len() >= 2);
        positions.push(event.position.clone());
    }
    assert_eq!(positions[0], positions[1], "a repeated read of one native retained report became a new event");
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn scans_and_live_share_the_owned_reader_and_native_catalog_queries() {
    let provider = fixture();
    let scan = provider
        .acquire(
            "owned-native-fixture",
            &SnapshotOptions {
                plans: 2,
                collect_shared_resources: true,
                collect_request_memory: true,
                ..Default::default()
            },
            |_, _| unreachable!("this scan does not select native failures"),
        )
        .await
        .unwrap();
    let snapshot = scan.base().fields();
    assert!(snapshot.tables.iter().any(|table| table.name == "smoke_rows"));
    assert!(snapshot.columns.iter().any(|column| column.table == "smoke_rows"));
    assert!(snapshot.indexes.iter().any(|index| index.table == "smoke_rows"));
    assert!(snapshot.workload.is_some());
    for name in
        [culprit_model::Source::SHARED_RESOURCE_DETAILS.name, culprit_model::Source::CURRENT_REQUEST_MEMORY.name]
    {
        let unsupported = scan.base().source_outcome(name).unwrap();
        assert_eq!(unsupported.state, SourceState::Unavailable);
        assert!(unsupported.reason.as_ref().and_then(culprit_model::LocalizedText::source).is_some());
    }
    let live = provider.live().await.unwrap();
    assert!(!live.taken_at.is_empty());
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
}
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn native_settings_use_shared_pages_and_preserve_global_scope_after_session_overrides() {
    let provider = fixture();
    let (_, complete, observations) = capture(&provider, MysqlSnapshotKind::Settings).await;
    assert!(complete.scopes.iter().all(SnapshotScope::is_whole));
    assert!(observations.len() > 2);
    let timeout = observations
        .iter()
        .find_map(|setting| {
            let MysqlSnapshotRow::Setting(row) = &setting.record else { panic!("native global variable") };
            let setting = row.clone().into_observation().unwrap();
            matches!(setting.name.as_str(), "max_execution_time" | "max_statement_time").then_some(setting.value_in_use)
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout.parse::<f64>().unwrap(),
        0.0,
        "the collector's own session timeout must not become a global configuration observation"
    );
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn disabled_activity_instrumentation_is_unknown_and_never_a_complete_empty_poll() {
    use mysql_async::prelude::Queryable;
    let provider = fixture();
    let mut admin = provider.connector.connect_unconfigured().await.unwrap();
    admin
        .query_drop("UPDATE performance_schema.setup_consumers SET ENABLED='NO' WHERE NAME='events_statements_current'")
        .await
        .unwrap();
    let budget = activity::bounded_budget(&CollectionBudget::default());
    let mut source = frozen_reader(&provider, CaptureSelection::Activity, &budget);
    let result = source.observe().await;
    admin
        .query_drop(
            "UPDATE performance_schema.setup_consumers SET ENABLED='YES' WHERE NAME='events_statements_current'",
        )
        .await
        .unwrap();
    admin.disconnect().await.unwrap();
    let FrozenCapture::Activity(frame) = result.unwrap() else { panic!("native activity") };
    assert_eq!(frame.snapshot.coverage.state, SourceState::Partial);
    assert!(!frame.snapshot.coverage.complete_scope);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert!(activity(&provider).await.0.snapshot.coverage.complete_scope);
}

/// A source that couldn't be read is something else than one in which nothing was found.
fn assert_read_and_found(
    what: &str,
    complete: &SnapshotRecheck<MysqlSettingsFrame>,
    records: &[SnapshotRecord<MysqlSnapshotRow>],
) {
    let not_complete = complete.scopes.iter().filter_map(|scope| match scope {
        SnapshotScope::NotApplicable { .. } => None,
        whole if whole.is_whole() => None,
        SnapshotScope::Available { source, failure, .. } => Some((source.as_str(), failure.as_ref())),
        SnapshotScope::Unavailable { source, failure } => Some((source.as_str(), Some(failure))),
    });
    let not_complete = not_complete.collect::<Vec<_>>();
    assert!(not_complete.is_empty(), "{what} wasn't read completely: {not_complete:?}");
    assert!(!records.is_empty(), "{what} is missing in a complete read");
}

/// InnoDB lists its transactions from a copy, and renews it only after nobody has read it for 100 ms. So a read soon after
/// another one, such as the last of the test before, doesn't have a transaction that began in between.
async fn until_innodb_lists(session: &mut mysql_async::Conn, transaction: &str) {
    use mysql_async::prelude::Queryable;
    let listed = format!("SELECT COUNT(*) FROM information_schema.INNODB_TRX WHERE {transaction}");
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        if session.query_first::<u64, _>(&listed).await.unwrap() == Some(1) {
            return;
        }
    }
    panic!("InnoDB never listed a transaction with {transaction}");
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_populated_replication_channel_and_open_transaction_preserve_scope_without_exporting_credentials() {
    use mysql_async::prelude::Queryable;
    let provider = fixture();
    let mut admin = provider.connector.connect_unconfigured().await.unwrap();
    let version = admin.query_first::<String, _>("SELECT VERSION()").await.unwrap().unwrap();
    let flavor = crate::connect::Flavor::of_version(&version);
    let (setup, cleanup) = match flavor {
        crate::connect::Flavor::Mysql if culprit_model::version_at_least(&version, [8, 0, 23]) => (
            "CHANGE REPLICATION SOURCE TO SOURCE_HOST='127.0.0.1',SOURCE_PORT=1,SOURCE_USER='fixture_user',SOURCE_PASSWORD='private-replication-fixture' FOR CHANNEL 'culprit_test'",
            "RESET REPLICA ALL FOR CHANNEL 'culprit_test'",
        ),
        crate::connect::Flavor::Mysql => (
            "CHANGE MASTER TO MASTER_HOST='127.0.0.1',MASTER_PORT=1,MASTER_USER='fixture_user',MASTER_PASSWORD='private-replication-fixture' FOR CHANNEL 'culprit_test'",
            "RESET SLAVE ALL FOR CHANNEL 'culprit_test'",
        ),
        crate::connect::Flavor::Mariadb => (
            "CHANGE MASTER 'culprit_test' TO MASTER_HOST='127.0.0.1',MASTER_PORT=1,MASTER_USER='fixture_user',MASTER_PASSWORD='private-replication-fixture'",
            "RESET SLAVE 'culprit_test' ALL",
        ),
    };
    admin.query_drop(setup).await.unwrap();
    let (_, complete, records) = capture(&provider, MysqlSnapshotKind::Replication).await;
    admin.query_drop(cleanup).await.unwrap();
    assert_read_and_found("the replication channel", &complete, &records);
    assert!(records.iter().all(|row| {
        let MysqlSnapshotRow::Replication(point) = &row.record else { return false };
        point.is_valid() && !serde_json::to_string(point).unwrap().contains("private-replication-fixture")
    }));
    admin.query_drop("USE culprit_smoke").await.unwrap();
    admin.query_drop("START TRANSACTION").await.unwrap();
    admin.query_drop("UPDATE smoke_rows SET value=value WHERE id=1").await.unwrap();
    until_innodb_lists(&mut admin, "trx_mysql_thread_id=CONNECTION_ID()").await;
    let (_, complete, records) = capture(&provider, MysqlSnapshotKind::Cleanup).await;
    admin.query_drop("ROLLBACK").await.unwrap();
    admin.disconnect().await.unwrap();
    assert_read_and_found("the open transaction", &complete, &records);
    assert!(
        records.iter().all(
            |row| matches!(&row.record, MysqlSnapshotRow::Operational(set) if set.scope == MeasurementScope::Server)
        )
    );
}

/// The owned servers run hours ahead of UTC and behind it.
#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn an_open_transaction_is_as_old_as_it_is_in_the_scan_the_live_view_and_the_capture() {
    use mysql_async::prelude::Queryable;
    let provider = fixture();
    let mut holder = provider.connector.connect_unconfigured().await.unwrap();
    let id: u32 = holder.query_first("SELECT CONNECTION_ID()").await.unwrap().unwrap();
    holder.query_drop("USE culprit_smoke").await.unwrap();
    holder.query_drop("START TRANSACTION").await.unwrap();
    holder.query_drop("UPDATE smoke_rows SET value=value WHERE id=1").await.unwrap();
    let began = std::time::Instant::now();
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    let live = provider.live().await.unwrap();
    let (_, _, records) = capture(&provider, MysqlSnapshotKind::Cleanup).await;
    let scan = provider
        .acquire("owned-native-fixture", &SnapshotOptions::default(), |_, _| unreachable!("a plain scan"))
        .await
        .unwrap();
    // InnoDB notes the start in whole seconds.
    let possible = 1.0..=began.elapsed().as_secs_f64() + 2.0;
    holder.query_drop("ROLLBACK").await.unwrap();
    holder.disconnect().await.unwrap();

    let session = live.sessions.iter().find(|session| session.id == id.to_string()).unwrap();
    assert!(session.transaction_ms.is_some_and(|ms| possible.contains(&(ms / 1e3))), "{:?}", session.transaction_ms);
    let age = records
        .iter()
        .find_map(|row| {
            let MysqlSnapshotRow::Operational(set) = &row.record else { return None };
            (set.properties.get("session_id") == Some(&id.to_string()))
                .then(|| set.counters.iter().find(|counter| counter.key == "age_ms")?.value.integer())
        })
        .unwrap();
    assert!(age.is_some_and(|ms| possible.contains(&(ms as f64 / 1e3))), "{age:?}");
    let oldest = scan.base().fields().pressure.as_ref().unwrap().oldest_transaction.as_ref().unwrap();
    assert_eq!(oldest.session, id.to_string());
    assert!(possible.contains(&oldest.seconds), "{}", oldest.seconds);
    // Each owned server is minutes old, and so is the peak of its connections.
    let peak = scan.base().fields().pressure.as_ref().unwrap().signals.iter();
    let peak = peak.filter(|signal| signal.key == culprit_model::resources::signal_id::MAX_USED_CONNECTIONS_AGO);
    assert!(peak.into_iter().all(|signal| signal.value < 3600.0));
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn a_run_in_the_slow_log_is_found_in_the_minute_in_which_it_ran() {
    use culprit_mysql_knowledge::reads::acquire::slowlog;
    use mysql_async::prelude::Queryable;
    let provider = fixture();
    let mut admin = provider.connector.connect_unconfigured().await.unwrap();
    let (log, output): (u8, String) =
        admin.query_first("SELECT @@GLOBAL.slow_query_log, @@GLOBAL.log_output").await.unwrap().unwrap();
    admin.query_drop("SET GLOBAL log_output='TABLE'").await.unwrap();
    admin.query_drop("SET GLOBAL slow_query_log=1").await.unwrap();
    let mut app = provider.connector.connect_unconfigured().await.unwrap();
    app.query_drop("USE culprit_smoke").await.unwrap();
    app.query_drop("SET SESSION long_query_time=0").await.unwrap();
    app.query_drop("SELECT SLEEP(0.1) AS found_in_its_minute").await.unwrap();
    // The server answers first and writes to its log then. When it takes the next statement, it has written.
    app.query_drop("DO 1").await.unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
    app.disconnect().await.unwrap();
    admin.query_drop(format!("SET GLOBAL slow_query_log={log}")).await.unwrap();
    admin.query_drop(format!("SET GLOBAL log_output='{output}'")).await.unwrap();
    admin.disconnect().await.unwrap();

    let minute = |offset: f64| culprit_model::format::iso_from_epoch(now + offset);
    let mut reader = ReadSession::new(provider.connector.clone(), CollectionBudget::default(), Scope::Database);
    let names = names::stored(provider.connector.flavor(), "culprit_smoke");
    let (runs, _) = slowlog::read_runs(&mut reader, names, &minute(-60.0), Some(&minute(60.0))).await.unwrap();
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let run = runs.iter().find(|run| run.sql.contains("found_in_its_minute")).unwrap();
    assert!((run.at - now).abs() < 60.0 && run.ms >= 100.0, "{} at {now}: {} ms", run.at, run.ms);
}

/// What one of these reads may use at most.
fn most(read: InstanceRead) -> CollectionBudget {
    read.declared().bounded(&CollectionBudget::default())
}

fn rows_of_a_server(capture: FrozenCapture) -> FrozenRows {
    let FrozenCapture::Rows(rows) = capture else { panic!("another capture") };
    *rows
}

fn failures(capture: FrozenCapture) -> RowsFrame<MysqlErrorLogObservation> {
    let FrozenRows::NativeFailures(frame) = rows_of_a_server(capture) else { panic!("rows of another read") };
    frame
}

fn session_memory(capture: FrozenCapture) -> RowsFrame<SessionMemoryObservation> {
    let FrozenRows::SessionMemory(frame) = rows_of_a_server(capture) else { panic!("rows of another read") };
    frame
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn retained_error_log_metadata_is_shared_bounded_and_message_free() {
    use crate::{native::error_log, read::QueryRead};
    let provider = fixture();
    let mut reader = ReadSession::new(provider.connector.clone(), most(InstanceRead::NativeFailures), Scope::Server);
    let context = error_log::context::read(&mut reader).await;
    let (context, _) = match context {
        Ok(context) => context,
        Err(error) => {
            // MariaDB and older MySQL must stop after the native platform guard, before MySQL-only source SQL.
            assert_eq!(reader.query_count(), 8, "seven owned setup statements plus one platform guard");
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
            assert_eq!(error.code, ErrorCode::Unsupported);
            match provider.discover_instance(&CollectionBudget::default(), Ok).await {
                Ok(instance) => {
                    assert!(instance.identity.is_valid());
                    assert!(!instance.reads.contains(&InstanceRead::NativeFailures));
                    assert!(!instance.reads.is_empty());
                }
                Err(error) => assert_eq!(error.code, ErrorCode::Unsupported),
            }
            assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
            return;
        }
    };
    let identity = native::one(&mut reader, "SELECT @@GLOBAL.server_uuid AS uuid", vec![]).await.unwrap();
    assert_eq!(context.instance.resource.native.id, native::text(&identity, "uuid").unwrap().to_ascii_lowercase());
    assert_eq!(context.instance.resource.kind, SharedResourceKind::Instance);
    assert_eq!(
        context.instance.resource.namespace.qualifiers.get("server_uuid"),
        Some(&context.instance.resource.native.id)
    );

    let rows = reader
        .read(
            &error_log::query(),
            vec![crate::rows::Value::UInt((error_log::MAX_ROWS + 1) as u64)],
            error_log::MAX_ROWS + 1,
        )
        .await
        .unwrap();
    assert!(rows.len() >= 2, "the owned default MySQL image should retain its startup diagnostics");
    for row in &rows {
        assert!(!row.has_column("data"), "the actual SQL result must omit free-form native messages");
        assert!(!row.has_column("message"));
        assert!(row.has_column("error_code") && row.has_column("priority") && row.has_column("subsystem"));
    }
    let first = error_log::decode(&rows[0], 0).unwrap();
    let micros = native::integer(&rows[0], "logged_microseconds").unwrap();
    let expected_clock = native::one(
        &mut reader,
        "SELECT DATE_FORMAT(FROM_UNIXTIME(?), '%Y-%m-%dT%H:%i:%s.%fZ') AS native_utc",
        vec![crate::rows::Value::from(format!("{}.{:06}", micros / 1_000_000, micros % 1_000_000))],
    )
    .await
    .unwrap();
    assert_eq!(first.logged_at, native::text(&expected_clock, "native_utc").unwrap());
    assert!(first.message.is_none());
    assert!(!reader.read_metrics().unwrap().has_unconfirmed_work());
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);

    let discovered = provider.discover_instance(&CollectionBudget::default(), Ok).await.unwrap();
    assert_eq!(discovered.identity, context.instance.resource);
    assert!(discovered.reads.contains(&InstanceRead::NativeFailures));
    assert_eq!(
        discovered.reads.contains(&InstanceRead::SessionMemory),
        culprit_model::version_at_least(provider.connector.version().expect("qualified native version"), [8, 0, 31]),
    );
    let budget = CollectionBudget { page_rows: error_log::MAX_ROWS as u32, ..Default::default() };
    let selection = || CaptureSelection::Instance {
        identity: context.instance.resource.clone(),
        read: InstanceRead::NativeFailures,
    };
    let mut reader = frozen_reader(&provider, selection(), &budget);
    let RowsFrame { owner, rows, .. } = failures(read_frozen(&mut reader).await);
    assert!(reader.query_count() <= most(InstanceRead::NativeFailures).max_queries);
    assert_eq!(owner.member, context.instance.resource);
    assert_eq!(owner.process_epoch, native::local_context::process_epoch(context.instance.started_second));
    assert!(!rows.is_empty());
    assert!(rows.len() <= error_log::MAX_ROWS);
    assert!(rows.iter().all(|row| row.is_valid() && row.message.is_none()));

    let limited_budget = CollectionBudget { page_rows: 1, max_snapshot_rows: 1, ..budget.clone() };
    let mut reader = frozen_reader(&provider, selection(), &limited_budget);
    let RowsFrame { coverage, rows, .. } = failures(read_frozen(&mut reader).await);
    assert!(!coverage.complete_scope);
    assert_eq!(rows.len(), 1);
    let mut limited = fixture_spec();
    limited.user = Some(std::env::var("CULPRIT_SMOKE_LIMITED_USER").expect("owned limited monitoring fixture"));
    limited.password =
        Some(std::env::var("CULPRIT_SMOKE_LIMITED_PASSWORD").expect("owned limited monitoring fixture").into());
    let limited = crate::MysqlProvider::new(&limited).unwrap();
    let mut source = frozen_reader(&limited, selection(), &budget);
    let error = source.observe().await.err().expect("unreadable source cannot become an empty native buffer");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(error.code, ErrorCode::PermissionDenied);
}

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn session_allocations_are_shared_bounded_and_context_only() {
    use crate::native::session_memory::{MAX_ROWS, SessionMemory};
    use culprit_mysql_knowledge::reads::{Point, Proof, capture::instance::InstanceQuery};
    use mysql_async::prelude::Queryable;
    use std::{
        future::{Future, poll_fn},
        panic::AssertUnwindSafe,
        task::Poll,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    let provider = fixture();
    let budget = most(InstanceRead::SessionMemory);
    let mut reader = ReadSession::new(provider.connector.clone(), budget.clone(), Scope::Server);
    let server = match provider.discover_instance(&CollectionBudget::default(), Ok).await {
        Ok(found) if found.reads.contains(&InstanceRead::SessionMemory) => found.identity,
        _ => {
            let any = instance::resource(Flavor::Mysql, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
            let error = Point::<SessionMemory>::observe(&mut reader, &any, MAX_ROWS).await.err().unwrap();
            assert_eq!(reader.query_count(), 8, "seven owned setup statements plus the native platform guard");
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
            assert_eq!(error.code, ErrorCode::Unsupported);
            return;
        }
    };
    assert_eq!(server.kind, SharedResourceKind::Instance);
    let observed = Point::<SessionMemory>::observe(&mut reader, &server, MAX_ROWS).await;
    let metrics = reader.read_metrics();
    let shutdown = reader.close().await;
    let (observed, (proof, _)) = observed.unwrap();
    assert_eq!(shutdown, SourceShutdown::Quiescent);
    assert!(metrics.unwrap().is_valid());
    let own = proof.server().connection_id.to_string();
    assert!(session_memory(observed).rows.iter().all(|row| row.session.id != own));

    // The nonce lock keeps this owned actor current until capture finishes. Its finite native wait is a cleanup
    // backstop, not an assumption that a sleep happens to overlap a slower capture on an emulated server.
    let nonce = format!(
        "culprit_memory_{}_{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros()
    );
    let mut holder = provider.connector.connect_unconfigured().await.unwrap();
    let mut actor = provider.connector.connect_unconfigured().await.unwrap();
    let actor_id = actor.id().to_string();
    let acquired = tokio::time::timeout(
        Duration::from_secs(2),
        holder.exec_first::<u64, _, _>("/* culprit */ SELECT GET_LOCK(?,0)", (&nonce,)),
    )
    .await;
    if !matches!(acquired, Ok(Ok(Some(1)))) {
        // Drop closes a possibly uncertain holder socket; no followup SQL is sent after an uncertain response.
        drop(holder);
        let _ = tokio::time::timeout(Duration::from_secs(2), actor.disconnect()).await;
        panic!("the owned fixture could not acquire its nonce lock");
    }
    let actor_nonce = nonce.clone();
    let actor_task = tokio::spawn(async move {
        let result = actor.exec_first::<u64, _, _>("/* culprit */ SELECT GET_LOCK(?,30)", (&actor_nonce,)).await;
        let closed = actor.disconnect().await;
        (result, closed)
    });
    let mut ready_reader = ReadSession::new(
        provider.connector.clone(),
        CollectionBudget {
            statement_timeout_ms: 1_000,
            total_timeout_ms: 5_000,
            max_queries: 64,
            ..Default::default()
        },
        Scope::Server,
    );
    let mut capture_reader = ReadSession::new(provider.connector.clone(), budget.clone(), Scope::Server);
    let mut capture_work = Box::pin(async {
        session_memory_actor_ready(&mut ready_reader, &actor_id, &nonce).await?;
        if ready_reader.close().await == SourceShutdown::Unconfirmed {
            return Err(CollectionStop::CancellationUnconfirmed.error());
        }
        Point::<SessionMemory>::observe(&mut capture_reader, &server, MAX_ROWS).await
    });
    // Catch a test/provider panic while retaining the native readers, so close still owns any in-flight query.
    let captured = poll_fn(|cx| match std::panic::catch_unwind(AssertUnwindSafe(|| capture_work.as_mut().poll(cx))) {
        Ok(Poll::Ready(value)) => Poll::Ready(Ok(value)),
        Ok(Poll::Pending) => Poll::Pending,
        Err(panic) => Poll::Ready(Err(panic)),
    })
    .await;
    drop(capture_work);
    let queries = capture_reader.query_count();
    let capture_metrics = capture_reader.read_metrics();
    let readiness_shutdown = ready_reader.close().await;
    let capture_shutdown = capture_reader.close().await;
    // Cleanup precedes every assertion, source error and resumed panic. Disconnecting the holder releases the
    // nonce lock, so the actor completes and disconnects itself; no named lock or fixture session is retained.
    let released = tokio::time::timeout(Duration::from_secs(2), holder.disconnect()).await;
    let mut actor_task = actor_task;
    let actor_result = tokio::time::timeout(Duration::from_secs(35), &mut actor_task).await;
    if actor_result.is_err() {
        actor_task.abort();
        let _ = actor_task.await;
    }
    let captured = match captured {
        Ok(captured) => captured,
        Err(panic) => std::panic::resume_unwind(panic),
    };
    released.expect("owned holder disconnect deadline").expect("owned holder disconnected");
    let actor_result = actor_result.expect("owned actor exceeded its finite native lock deadline").unwrap();
    assert_eq!(actor_result.0.unwrap(), Some(1));
    actor_result.1.unwrap();
    assert_eq!(readiness_shutdown, SourceShutdown::Quiescent);
    assert_eq!(capture_shutdown, SourceShutdown::Quiescent);
    let captured = session_memory(captured.unwrap().0);
    assert!(queries <= budget.max_queries);
    assert!(!capture_metrics.unwrap().has_unconfirmed_work());
    let participant =
        captured.rows.iter().find(|row| row.session.id == actor_id).expect("owned actor session was retained");
    assert_eq!(participant.identity.id, participant.session.generation);
    assert_eq!(participant.identity.qualifiers["server_uuid"], server.native.id);
    assert!(participant.tracking_enabled);
    assert!(participant.current_bytes.is_some());
    let event = participant.current_context.as_ref().expect("the owned lock actor was current throughout capture");
    assert!(!event.request.id.is_empty());
    assert!(!event.request.generation.is_empty());
    assert!(canonical_time(&event.observed_at).is_ok());

    let mut reader = frozen_reader(
        &provider,
        CaptureSelection::Instance { identity: server.clone(), read: InstanceRead::SessionMemory },
        &budget,
    );
    let RowsFrame { owner, coverage, .. } = session_memory(read_frozen(&mut reader).await);
    assert_eq!(owner.member, server);
    assert!(reader.query_count() <= budget.max_queries);
    assert_eq!(coverage.source, crate::sources::SESSION_MEMORY.name);
    assert_eq!(provider.connector.source_shutdown(), SourceShutdown::Quiescent);
}

async fn session_memory_actor_ready(reader: &mut ReadSession, actor_id: &str, nonce: &str) -> Result<()> {
    use crate::read::QueryRead;
    use crate::rows::Value;
    use std::time::Duration;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rows = reader
            .read(
                "SELECT COUNT(*) AS waiting FROM performance_schema.metadata_locks l
            JOIN performance_schema.threads t ON t.THREAD_ID=l.OWNER_THREAD_ID
            WHERE t.PROCESSLIST_ID=? AND l.OBJECT_TYPE='USER LEVEL LOCK'
              AND l.OBJECT_NAME=? AND l.LOCK_STATUS='PENDING'",
                vec![Value::from(actor_id), Value::from(nonce)],
                1,
            )
            .await?;
        if rows.first().is_some_and(|row| matches!(row.unsigned("waiting"), Ok(Some(1)))) {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(Error::new(ErrorCode::Timeout, "the owned actor never established its pending nonce lock"));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[test]
fn digest_decoder_preserves_missing_and_oversized_text_without_a_replacement() {
    use crate::rows::Value;
    for (bytes, reason) in
        [(Value::Null, PayloadUnavailable::Missing), (Value::UInt(1025), PayloadUnavailable::Oversized)]
    {
        let row = crate::rows::Rec::from_values(vec![
            ("schema_name", "shop".into()),
            ("digest", "0123456789abcdef0123456789abcdef".into()),
            ("sql_text", Value::Null),
            ("source_text_bytes", bytes.clone()),
        ]);
        let native = native::statements::definition(&row, "shop", 1024, crate::fixture_owner().grammar()).unwrap();
        assert_eq!(native.sql, DefinitionPayload::Unavailable { reason });
        assert_eq!(native.source_text_bytes.as_deref(), (bytes != Value::Null).then_some("1025"));
    }
}
