//! What MySQL counts since its start, from a saved capture to the finding.
use culprit_core::{Observation, ObservationBody, telemetry::*};
use culprit_model::{
    DatabaseIdentity, MeasurementScope, NativeIdentity, Severity, StateSourceCoverage,
    catalog::{NativeCatalogCounters, NativeCatalogDefinition},
    check_evidence::CheckStatus,
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
};
use culprit_mysql_knowledge::operations::{GLOBAL_STATUS, METADATA_LOCKS, TABLE_IO, WAITS};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionTarget, SourcePartition};

use super::{
    operational_tests::{RECORDED_AT, display, policy, seal_between, seal_operational},
    saved_source_tests::Capture,
};

const DAYS: u64 = 10;
const HOURS: u64 = DAYS * 24;

fn capture(dataset: SnapshotDataset, reads: &[&str], records: Vec<TelemetryRecord>) -> Capture {
    let rows = |read: &str| records.iter().filter(|row| sample(row).source.as_str() == read).count() as u32;
    let target = DatabaseIdentity::server(engine_ids::MYSQL, "shop", "mysql.example.invalid", 3306, None);
    let source = CollectionDescription {
        target: CollectionTarget::Database(target),
        partition: SourcePartition::Target,
        source: "synthetic-mysql".into(),
        continuity: culprit_model::time::SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: records.len() as u32,
            sources: reads.iter().map(|read| StateSourceCoverage::collected((*read).into(), rows(read))).collect(),
        }),
    };
    (source, records)
}

fn sample(row: &TelemetryRecord) -> &Observation {
    let TelemetryRecord::Operational(sample) = row else { panic!("only counters are saved here") };
    sample
}

/// Counters of one thing since the start of the server.
fn counted(source: &str, identity: NativeIdentity, counters: &[(&str, u64, CounterUnit)]) -> TelemetryRecord {
    let scope = if source == TABLE_IO { MeasurementScope::Database } else { MeasurementScope::Server };
    let counters = counters.iter().map(|&(name, value, unit)| NativeCounterSample {
        nature: CounterNature::Cumulative,
        ..NativeCounterSample::gauge(name, value, unit, scope, source, name)
    });
    let set = NativeCounterSet {
        identity,
        scope,
        counters: counters.collect(),
        properties: Default::default(),
        ratios: vec![],
        ratio_gaps: vec![],
    };
    TelemetryRecord::Operational(Observation::from_counters(source, set).unwrap())
}

/// The status of a server that started ten days ago, with this row of another read.
fn beside_the_status(row: Option<TelemetryRecord>) -> Vec<TelemetryRecord> {
    let status = |name, value, unit| counted(GLOBAL_STATUS, NativeIdentity::new(name), &[(name, value, unit)]);
    let uptime = status("Uptime", HOURS * 3_600, CounterUnit::Seconds);
    let statements = status("Questions", 1_000_000, CounterUnit::Count);
    [uptime, statements].into_iter().chain(row).collect()
}

fn catalog(source: &str, key: &str, object_type: &str, properties: &[(&str, &str)]) -> TelemetryRecord {
    let identity = NativeIdentity::new(key).qualified("schema", "shop");
    let row = NativeCatalogCounters {
        catalog: NativeCatalogDefinition {
            identity: identity.clone(),
            object_type: object_type.into(),
            properties: properties.iter().map(|(name, value)| ((*name).into(), (*value).into())).collect(),
            digests: Default::default(),
            definition: None,
            predicate: None,
        },
        counters: NativeCounterSet {
            identity,
            scope: MeasurementScope::Database,
            counters: vec![],
            properties: [("object_type".into(), object_type.into())].into(),
            ratios: vec![],
            ratio_gaps: vec![],
        },
    };
    let key = row.catalog.key().unwrap();
    TelemetryRecord::Operational(Observation::sample(source, key, ObservationBody::CatalogCounters(Box::new(row))))
}

/// The findings of a check for a capture that is judged beside the saved tables and indexes.
async fn judged(check: &str, reads: &[&str], rows: Vec<TelemetryRecord>) -> (CheckStatus, Vec<(Severity, String)>) {
    const TABLES: &str = "information_schema.tables";
    const INDEXES: &str = "information_schema.statistics";
    let table = [("name", "orders"), ("engine", "InnoDB"), ("table_type", "BASE TABLE"), ("has_pk", "1")];
    let index = |number: usize| {
        let (name, column) = (format!("ix_{number}"), format!("column_{number}"));
        let properties = [
            ("table_name", "orders"),
            ("index_name", &name),
            ("non_unique", "1"),
            ("seq", "1"),
            ("column_name", &column),
            ("collation", "A"),
            ("index_type", "BTREE"),
            ("visible", "YES"),
        ];
        catalog(INDEXES, &format!("[\"orders\",\"{name}\",\"1\"]"), "index-column", &properties)
    };
    let earlier = async |(source, records): Capture| {
        seal_between(source, records, "2020-01-01T11:00:00Z", "2020-01-01T11:00:01Z").await
    };
    let tables = vec![catalog(TABLES, "[\"orders\"]", "table", &table)];
    let tables = earlier(capture(SnapshotDataset::Tables, &[TABLES], tables)).await;
    let indexes = earlier(capture(SnapshotDataset::Indexes, &[INDEXES], (1..=7).map(index).collect())).await;

    let (source, rows) = capture(SnapshotDataset::Operational, reads, rows);
    let counters = seal_operational(source, rows).await;
    let output = policy().synthesize_captures(&counters, &[&tables, &indexes], RECORDED_AT, &display()).unwrap();
    output.validate().unwrap();
    let checks = &output.description.finding_evaluations.checks;
    let status = checks.iter().find(|state| state.check == check).unwrap().status;
    let found = output.findings.iter().filter(|row| row.finding.check == check);
    // A finding leads to the saved row that it rests on.
    let found = found.inspect(|row| assert!(!row.inputs.is_empty()));
    (status, found.map(|row| (row.finding.severity, row.finding.title.clone())).collect())
}

#[tokio::test]
async fn seven_indexes_are_reported_when_the_saved_counters_show_fifty_thousand_written_rows_a_day() {
    let written = async |rows_a_day: u64| {
        let count = |name, value| (name, value, CounterUnit::Count);
        let rows =
            [count("fetches", 0), count("inserts", rows_a_day * DAYS - 2), count("updates", 1), count("deletes", 1)];
        let orders = counted(TABLE_IO, NativeIdentity::new("orders").qualified("schema", "shop"), &rows);
        judged("over-indexed", &[GLOBAL_STATUS, TABLE_IO], beside_the_status(Some(orders))).await
    };
    assert_eq!(written(49_999).await, (CheckStatus::Assessed, vec![]));
    let (status, found) = written(50_000).await;
    assert_eq!(status, CheckStatus::Findings);
    let [(severity, title)] = found.as_slice() else { panic!("{found:?}") };
    assert_eq!(*severity, Severity::Low);
    assert!(title.contains("orders"), "{title}");
}

#[tokio::test]
async fn metadata_locks_are_reported_from_a_minute_an_hour_and_unknown_when_nobody_measured_them() {
    const CHECK: &str = "metadata-lock-waits";
    let reads = [GLOBAL_STATUS, WAITS];
    let waited = async |ms_an_hour: u64| {
        let time = ("wait-time", ms_an_hour * HOURS * 1_000_000_000, CounterUnit::Picoseconds);
        let locks = counted(
            WAITS,
            NativeIdentity::new(METADATA_LOCKS),
            &[("tasks", ms_an_hour.min(1), CounterUnit::Count), time],
        );
        judged(CHECK, &reads, beside_the_status(Some(locks))).await
    };
    for quiet in [0, 59_999] {
        assert_eq!(waited(quiet).await, (CheckStatus::Assessed, vec![]), "{quiet}");
    }
    let (status, found) = waited(60_000).await;
    assert_eq!(status, CheckStatus::Findings);
    let title = "Sessions on this server waited 4 h for metadata locks since MySQL started 10 days ago";
    assert_eq!(found, [(Severity::Low, title.to_string())]);
    // Without its row there is no answer. That isn't the same as a server on which nobody waited.
    let (status, found) = judged(CHECK, &reads, beside_the_status(None)).await;
    assert_eq!((status, found), (CheckStatus::InsufficientEvidence, vec![]));
}
