//! How long files took and how full disks are, from a saved capture to the finding.
use culprit_clickhouse_knowledge::evidence::{ClickHouseDiskSpace, ClickHouseObservation, ClickhouseFact};
use culprit_core::{Observation, ObservationBody, facts::EngineFact, telemetry::*};
use culprit_model::{
    DatabaseIdentity, MeasurementScope, NativeIdentity, Severity, StateSourceCoverage,
    check_evidence::CheckStatus,
    derived_diagnosis::DerivedParticipantRole,
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    plan::DefinitionPayload,
    workload::share::{StorageUse, StorageWork},
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::derived_diagnosis::participants::{
    DerivedParticipantStatement as Statement, DerivedRolesAt, DerivedStatementSupport, DerivedWhen,
};

use super::{
    case_reading::TakingPart,
    operational_tests::{RECORDED_AT, display, policy, seal_between, seal_operational},
    saved_source_tests::{Capture, after_a_month, postgres_server},
};
use crate::capture_fixtures::{
    cleanup::{CleanupCase, cleanup_evidence},
    clickhouse::clickhouse_failure,
    slow_files::{PAGES, STATEMENT, slow_file, who_read},
};

const READS: u64 = 500_000;

/// A SQL Server database whose data file took this many milliseconds for each read.
fn mssql_file(average: u64) -> Capture {
    slow_file(average, None)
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

/// It had a part in it in this time, and nothing else.
fn contributed(from: &str, until: &str) -> [DerivedRolesAt; 1] {
    let when = DerivedWhen::measured(from, until).unwrap();
    [DerivedRolesAt { when, roles: [DerivedParticipantRole::Contributor].into() }]
}

/// The capture of the files names no statement. The history of an hour before does, if the server counted in that hour.
#[tokio::test]
async fn a_saved_slow_file_names_who_read_from_it_in_the_history_beside_it() {
    let (started, hour, analyzed_at) = ("2020-01-01T05:00:00Z", 6, "2020-01-01T22:00:00Z");
    let judged = async |average, started_at: Option<&str>, hours: &[u32]| {
        let (source, rows) = slow_file(average, started_at);
        let mut beside = Vec::new();
        for hour in hours {
            let (history, statements) = who_read(&source.target, *hour);
            let (from, until) =
                (format!("2020-01-01T{:02}:05:00Z", hour + 1), format!("2020-01-01T{:02}:05:01Z", hour + 1));
            beside.push(seal_between(history, statements, &from, &until).await);
        }
        let sealed = seal_operational(source, rows).await;
        let output = policy().synthesize_captures(&sealed, &beside.iter().collect::<Vec<_>>(), analyzed_at, &display());
        let output = output.unwrap();
        output.validate().unwrap();
        output.findings.into_iter().find(|row| row.finding.check == "slow-storage")
    };
    let caveat = |row: &culprit_core::DerivedFinding| row.finding.caveats.last().unwrap().to_string();

    for hours in [&[hour][..], &[hour - 1, hour, 20], &[20, hour]] {
        let row = judged(20, Some(started), hours).await.unwrap();
        let reader = row.case.participants.only(DerivedParticipantRole::Contributor);
        assert_eq!(reader.roles, contributed("2020-01-01T06:00:00Z", "2020-01-01T07:00:00Z"));
        let [Statement::Supported { statement, support }] = &reader.statements[..] else { panic!("{reader:?}") };
        assert!(matches!(&statement.sql, DefinitionPayload::Available { text, .. } if text == STATEMENT));
        let used = StorageUse { work: StorageWork::PagesRead, own: PAGES as f64, listed: PAGES as f64 };
        assert_eq!(support[0].why, DerivedStatementSupport::UsedStorage { used });
        assert_eq!(row.inputs.len(), 1, "the finding still rests on the row of the file alone");
        assert!(caveat(&row).starts_with("The server doesn’t say since when it has counted these files."));
    }
    // It was restarted in that hour, or nobody knows when it started.
    for unknown in [Some("2020-01-01T06:30:00Z"), None] {
        let row = judged(20, unknown, &[hour]).await.unwrap();
        assert!(row.case.participants.entries.is_empty(), "{:?}", row.case.participants);
        assert!(caveat(&row).contains("can begin before these file statistics"), "{}", caveat(&row));
    }
    // Nothing that ran later is in these counters.
    for later in [&[20][..], &[]] {
        let row = judged(20, Some(started), later).await.unwrap();
        assert!(row.case.participants.entries.is_empty(), "{:?}", row.case.participants);
        assert!(caveat(&row).contains("weren’t read together with these file statistics"), "{}", caveat(&row));
    }
    assert!(judged(19, Some(started), &[hour]).await.is_none());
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
