//! How long files took and how full disks are, from a saved capture to the finding.
use crate::capture_fixtures::MssqlFact;
use culprit_clickhouse_knowledge::evidence::{ClickHouseDiskSpace, ClickHouseObservation, ClickhouseFact};
use culprit_core::{Observation, ObservationBody, facts::EngineFact, telemetry::*};
use culprit_model::{
    Counter, DatabaseIdentity, FileKind, MeasurementScope, NativeIdentity, ResetMarker, Severity, StateSourceCoverage,
    check_evidence::CheckStatus,
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    resources::{FileIoContext, FileIoCounters, FileScope},
};
use culprit_portable_roster::engine_ids;

use super::{
    operational_tests::{RECORDED_AT, display, mssql_database_base, policy, seal_operational},
    saved_source_tests::{Capture, after_a_month, postgres_server},
};
use crate::capture_fixtures::{
    cleanup::{CleanupCase, cleanup_evidence},
    clickhouse::clickhouse_failure,
};

const READS: u64 = 500_000;

/// A SQL Server database whose data file took this many milliseconds for each read.
fn mssql_file(average: u64) -> Capture {
    let id = culprit_model::coverage::sources::FILE_LATENCY;
    let source =
        mssql_database_base(SnapshotDataset::Operational, vec![StateSourceCoverage::collected(id.into(), 1)], 1);
    let file = FileIoCounters {
        native_database_id: "5".into(),
        database: Some(source.target.database().unwrap().database.clone()),
        file_id: "1".into(),
        native_name: Some("shop_data".into()),
        native_type: Some("0".into()),
        kind: FileKind::Data,
        context: FileIoContext::STORAGE,
        scope: FileScope::Database,
        reset: ResetMarker::Unknown,
        reads: Counter::new(READS),
        read_ms: Some(Counter::new(READS * average)),
        queued_read_ms: None,
        read_bytes: Some(Counter::new(READS * 8192)),
        writes: Counter::new(0),
        write_ms: Some(Counter::new(0)),
        queued_write_ms: None,
        write_bytes: Some(Counter::new(0)),
        logical_size: None,
        maximum_size: None,
        size_on_disk_bytes: None,
        sample_uptime_ms: Some(Counter::new(86_400_000)),
    };
    let key = culprit_mssql::resources::files::file_io_key(&file);
    let fact = EngineFact::Mssql(MssqlFact::FileIo(Box::new(file)));
    (source, vec![TelemetryRecord::Operational(Observation::sample(id, key, ObservationBody::Engine(fact)))])
}

/// A MySQL server with one table's file. Its time is in picoseconds, which outgrow the exact numbers of a float.
fn mysql_file(average: u64) -> Capture {
    const SOURCE: &str = culprit_mysql_knowledge::operations::FILES;
    let (mut source, _) = cleanup_evidence(CleanupCase::QualifiedEmptyRetention);
    source.target = DatabaseIdentity::server(engine_ids::MYSQL, "shop", "mysql.example.invalid", 3306, None).into();
    let snapshot = source.observation.snapshot().unwrap().clone();
    source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        records: 1,
        sources: vec![StateSourceCoverage::collected(SOURCE.into(), 1)],
        ..snapshot
    });
    let scope = MeasurementScope::Server;
    let counter = |name: &str, value, unit| NativeCounterSample {
        nature: CounterNature::Cumulative,
        ..NativeCounterSample::gauge(name, value, unit, scope, SOURCE, name)
    };
    let file = NativeCounterSet {
        identity: NativeIdentity::new("./shop/orders.ibd"),
        scope,
        counters: vec![
            counter("read_count", READS, CounterUnit::Count),
            counter("read_ps", READS * average * 1_000_000_000 + 1, CounterUnit::Picoseconds),
            counter("read_bytes", READS * 16_384, CounterUnit::Bytes),
            counter("write_count", 0, CounterUnit::Count),
        ],
        properties: [("event_name".into(), "wait/io/file/innodb/innodb_data_file".into())].into(),
        ratios: vec![],
        ratio_gaps: vec![],
    };
    (source, vec![TelemetryRecord::Operational(Observation::from_counters(SOURCE, file).unwrap())])
}

/// A PostgreSQL server that has counted since a day before the capture.
fn postgres_reads(average: u64) -> Capture {
    let values = serde_json::json!({
        "backend_type": "client backend", "object": "relation", "context": "normal", "op_bytes": 8192,
        "reads": READS, "read_time": (READS * average) as f64, "stats_reset": "2019-12-31T11:59:00Z",
    });
    postgres_server(160_000, "pg_stat_io", values)
}

#[tokio::test]
async fn saved_file_times_are_reported_from_twenty_milliseconds_a_read_with_their_row() {
    type Case = (fn(u64) -> Capture, Severity, bool);
    let cases: [Case; 3] = [
        // SQL Server doesn't say since when it counts, and MySQL's files belong to all databases of the server.
        (mssql_file, Severity::Low, false),
        (mysql_file, Severity::Low, false),
        (postgres_reads, Severity::Medium, true),
    ];
    for (case, (capture, severity, whole_server)) in cases.into_iter().enumerate() {
        let judged = async |average| {
            let (source, rows) = capture(average);
            let sealed = seal_operational(source, rows).await;
            let output = policy().synthesize_captures(&sealed, &[], RECORDED_AT, &display()).unwrap();
            output.validate().unwrap();
            let checks = &output.description.finding_evaluations.checks;
            let state = checks.iter().find(|state| state.check == "slow-storage").unwrap();
            assert!(state.reason.is_none(), "case {case}: {:?}", state.reason);
            (state.status, output.findings)
        };
        let (status, quiet) = judged(19).await;
        assert_eq!((status, quiet.len()), (CheckStatus::Assessed, 0), "case {case}");

        let (status, slow) = judged(20).await;
        assert_eq!(status, CheckStatus::Findings, "case {case}");
        let [row] = slow.as_slice() else { panic!("case {case}: {}", slow.len()) };
        assert_eq!((&*row.finding.check, row.finding.severity, row.inputs.len()), ("slow-storage", severity, 1));
        let names_the_server = row.finding.summary.contains("every database on the server");
        assert_eq!(names_the_server, whole_server, "case {case}: {}", row.finding.summary);
    }
}

/// A ClickHouse server with one local disk that is this full.
fn clickhouse_disk(used_percent: i64) -> Capture {
    let disk = ClickHouseObservation::DiskSpace(ClickHouseDiskSpace {
        node: "node-a".into(),
        database: "sales".into(),
        observed_us: 1_577_880_000_500_000,
        disk: "default".into(),
        available_bytes: (100 - used_percent as u64) << 30,
        total_bytes: 100 << 30,
    });
    let name = disk.source_name();
    let (mut source, _) = clickhouse_failure();
    source.observation = SourceObservation::plain_snapshot(StateSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        records: 1,
        sources: vec![StateSourceCoverage::observed(name.into(), 1, true)],
    });
    let key = disk.identity().key().unwrap();
    let fact = EngineFact::Clickhouse(ClickhouseFact::Observation(Box::new(disk)));
    (source, vec![TelemetryRecord::Operational(Observation::sample(name, key, ObservationBody::Engine(fact)))])
}

#[tokio::test]
async fn a_saved_disk_is_reported_when_it_is_nearly_full_and_weeks_before() {
    // As full as today for a month.
    assert!(after_a_month(|_| clickhouse_disk(79)).await.is_empty());
    let [tight] = after_a_month(|_| clickhouse_disk(80)).await.try_into().unwrap();
    assert_eq!((tight.id.as_str(), tight.severity), ("disk-space:node-a:default", Severity::Low));

    let [soon] = after_a_month(|day| clickhouse_disk(75 - day)).await.try_into().unwrap();
    assert_eq!(soon.title, "The disk default is full in about 25 days");
}

#[tokio::test]
async fn a_disk_that_is_cleaned_up_every_week_is_never_reported() {
    for weekday in 0..7 {
        let found = after_a_month(|day| clickhouse_disk(73 - (day + weekday) % 7 * 3)).await;
        assert!(found.is_empty(), "{weekday}: {found:?}");
    }
}
