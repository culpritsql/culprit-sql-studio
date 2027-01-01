//! Three adjacent observations of one Performance Schema digest with recorded time and disk-table counts.
use super::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_model::{MeasurementScope, ResetMarker};
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, NativeQueryIdentity, SharedResourceIdentity, SharedResourceKind},
    native_counters::{CounterNature, CounterUnit, NativeCounterSample, NativeCounterSet},
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
    time::SourceContinuity,
};
use culprit_mysql_knowledge::{digest_history::MYSQL_DIGEST_SOURCE, operations::INNODB_METRICS};
use culprit_protocol::{
    CollectionTarget, NativeReadContext, SourcePartition, StatementCounter, StatementCounterBlock,
    StatementCounterSample,
};
pub const MYSQL_DIGEST_FIXTURE_BIRTH: &str = "1577836800000000";
pub const MYSQL_DIGEST_FIXTURE_ID: &str = "5428c3a7ac044ed5a14b3b5442f49a08";
const PICOSECONDS_PER_MS: u64 = 1_000_000_000;

pub fn mysql_digest_sample(
    second: u32,
    calls: u64,
    elapsed_ms: u64,
    tables: u64,
    birth: &str,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let engine = culprit_portable_roster::engine_ids::MYSQL;
    let member = SharedResourceIdentity {
        engine: engine.clone(),
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("database-instance"),
        native: NativeIdentity::new("original-member"),
    };
    let partition = SourcePartition::InstanceLocal { member: Some(member), epoch: Some("native-start".into()) };
    let target = CollectionTarget::Database(culprit_model::DatabaseIdentity::server(
        engine,
        "shop",
        "route.invalid",
        1234,
        None,
    ));
    let snapshot = StateSnapshotDescription {
        dataset: SnapshotDataset::StatementCounters,
        observed_from: format!("2020-01-01T12:00:{second:02}Z"),
        observed_until: format!("2020-01-01T12:00:{:02}Z", second + 1),
        records: 1,
        sources: vec![StateSourceCoverage::collected(MYSQL_DIGEST_SOURCE.into(), 1)],
    };
    let execution = NativeReadContext {
        target: target.clone(),
        partition: partition.clone(),
        database_writable: Some(true),
        observed_from: snapshot.observed_from.clone(),
        observed_until: snapshot.observed_until.clone(),
    };
    let observation = SourceObservation::snapshot_acquisition(snapshot, Box::new(execution), None);
    let source = CollectionDescription {
        target,
        partition,
        source: format!("mysql-{MYSQL_DIGEST_SOURCE}"),
        continuity: SourceContinuity::Unverified,
        observation,
    };
    let identity = NativeQueryIdentity {
        query_id: MYSQL_DIGEST_FIXTURE_ID.into(),
        qualifiers: [("schema".into(), "shop".into()), ("first_seen_us".into(), birth.into())].into(),
    };
    let since_midnight =
        (birth.parse::<u64>().unwrap() - MYSQL_DIGEST_FIXTURE_BIRTH.parse::<u64>().unwrap()) / 1_000_000;
    let began = format!("2020-01-01T00:00:{since_midnight:02}Z");
    let counter = |key, unit, value: u64| StatementCounter { key, unit, total: MeasurementValue::count(value) };
    let point = StatementCounterSample {
        member: None,
        identity,
        scope: MeasurementScope::Database,
        observed_at: culprit_model::UtcInstant::parse(&source.observation.snapshot().unwrap().observed_from).unwrap(),
        reset: ResetMarker::At(began),
        distributions: vec![],
        totals: vec![
            counter(RuntimeMetricKey::Executions, RuntimeMetricUnit::Count, calls),
            counter(RuntimeMetricKey::Duration, RuntimeMetricUnit::Picoseconds, elapsed_ms * PICOSECONDS_PER_MS),
            counter(RuntimeMetricKey::TemporaryDiskTables, RuntimeMetricUnit::Count, tables),
        ],
    };
    (
        source,
        vec![TelemetryRecord::Operational(culprit_core::Observation::sample(
            MYSQL_DIGEST_SOURCE,
            point.key().unwrap(),
            culprit_core::ObservationBody::StatementCounterBlock(Box::new(StatementCounterBlock {
                samples: vec![point],
                earlier: None,
            })),
        ))],
    )
}

pub fn mysql_digest_windows() -> [(CollectionDescription, Vec<TelemetryRecord>); 3] {
    [(0, 3, 3, 0), (3, 27, 27, 0), (6, 39, 507, 24)]
        .map(|(at, calls, ms, tables)| mysql_digest_sample(at, calls, ms, tables, MYSQL_DIGEST_FIXTURE_BIRTH))
}

/// How often InnoDB has waited for a free page since it was started, on the same server.
pub fn mysql_free_page_waits(second: u32, count: u64) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, _) = mysql_digest_sample(second, 3, 3, 0, MYSQL_DIGEST_FIXTURE_BIRTH);
    let member = source.partition.member().unwrap().telemetry_id().unwrap();
    let mut snapshot = source.observation.snapshot().unwrap().clone();
    let (at, scope) = (snapshot.observed_from.clone(), MeasurementScope::Server);
    snapshot.dataset = SnapshotDataset::Operational;
    snapshot.sources = vec![StateSourceCoverage::collected(INNODB_METRICS.into(), 1)];
    source.observation = SourceObservation::plain_snapshot(snapshot);
    source.partition = SourcePartition::Target;
    source.source = "mysql-global-status".into();
    let started = "2020-01-01T00:00:00Z";
    let mut counter =
        NativeCounterSample::gauge("count_reset", count, CounterUnit::Count, scope, INNODB_METRICS, "count_reset");
    (counter.reset, counter.nature) = (ResetMarker::At(started.into()), CounterNature::Cumulative);
    let properties = [
        ("enabled", "1"),
        ("native_type", "status_counter"),
        ("product", "MySQL"),
        ("counter_member", &member),
        ("counter_observed_at", &at),
        ("time_enabled", started),
    ];
    let set = NativeCounterSet {
        identity: NativeIdentity::new("buffer_pool_wait_free"),
        scope,
        properties: properties.map(|(name, value)| (name.into(), value.into())).into(),
        counters: vec![counter],
        ratios: vec![],
        ratio_gaps: vec![],
    };
    let row = culprit_core::Observation::from_counters(INNODB_METRICS, set).unwrap();
    (source, vec![TelemetryRecord::Operational(row)])
}
