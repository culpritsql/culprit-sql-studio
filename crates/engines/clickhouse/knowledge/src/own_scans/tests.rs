use super::*;
use crate::evidence::{
    CLICKHOUSE_OPERATIONAL_SOURCE, ClickHouseDiskSpace, ClickHouseFailure, ClickHouseQueryFamily,
    ClickHouseQueryResources,
};
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, SourceContinuity, SourceState, StateSourceCoverage, plan::DefinitionPayload,
};
use culprit_protocol::{
    ObservedSample, ObservedSourceId, SourcePartition, StateSnapshotDescription,
    own_rows::{SharedBody, test_support::SavedRead},
};

const AT: &str = "2026-01-02T03:04:00Z";
const AN_HOUR_BEFORE: &str = "2026-01-02T02:04:00Z";

struct Row {
    source: ObservedSourceId,
    key: String,
    fact: ClickhouseFact,
}

impl StoredRow for Row {
    fn sample(&self) -> ObservedSample<'_> {
        ObservedSample::plain(&self.source, &self.key, MeasurementScope::Server)
    }
    fn is_valid(&self) -> bool {
        true
    }
    fn shared_body(&self) -> Option<SharedBody<'_>> {
        None
    }
}

impl Lends<ClickhouseFact> for Row {
    fn lend(&self) -> Option<&ClickhouseFact> {
        Some(&self.fact)
    }
}

fn row(point: ClickHouseObservation) -> Row {
    let (source, key) = (point.source_name(), point.identity().key().unwrap());
    Row { source: ObservedSourceId::new(source), key, fact: ClickhouseFact::Observation(Box::new(point)) }
}

fn moment(at: &str) -> i64 {
    culprit_model::parse_utc_instant(at).unwrap().timestamp_micros()
}

fn family(id: &str, text: &str) -> ClickHouseObservation {
    ClickHouseObservation::QueryFamily(ClickHouseQueryFamily {
        resources: Some(Box::new(ClickHouseQueryResources {
            latency_samples: 1,
            p95_ms: Some(0.0),
            ..Default::default()
        })),
        node: "node".into(),
        database: "demo".into(),
        family: id.into(),
        from: AN_HOUR_BEFORE.into(),
        until: AT.into(),
        population: serde_json::from_value(serde_json::json!({ "executions": 2, "elapsed_ms": 0, "families": 2 }))
            .unwrap(),
        first_seen: AN_HOUR_BEFORE.into(),
        last_seen: AN_HOUR_BEFORE.into(),
        sample: DefinitionPayload::sql_with_grammar(text, culprit_clickhouse_portable::PROFILE.grammar()),
        executions: 1,
        failures: 0,
        elapsed_ms: 0,
        max_ms: 0,
        rows_read: 0,
        bytes_read: 0,
        rows_returned: 0,
    })
}

fn failed_insert() -> ClickHouseObservation {
    let failure: ClickHouseFailure = serde_json::from_value(serde_json::json!({
        "node": "node", "database": "demo", "query_id": "write", "initial_query_id": "", "family": "7",
        "started_us": moment(AT) - 2_000_000, "ended_us": moment(AT) - 1_000_000, "query_duration_ms": 1000,
        "outcome": "ExceptionWhileProcessing", "exception_code": 252, "exception_name": "TOO_MANY_PARTS",
        "tables": ["demo.events"], "total_tables": 1, "read_rows": 0, "read_bytes": 0, "written_rows": 0,
        "written_bytes": 0, "memory_usage": 0, "profile": {}
    }))
    .unwrap();
    ClickHouseObservation::Failure(failure)
}

fn full_disk() -> ClickHouseObservation {
    ClickHouseObservation::DiskSpace(ClickHouseDiskSpace {
        node: "node".into(),
        database: "demo".into(),
        observed_us: moment(AT),
        disk: "default".into(),
        available_bytes: 5,
        total_bytes: 100,
    })
}

/// What a scan without a server gets from a read of the system tables that found these rows.
fn scan(rows: &[Row]) -> Result<ScanParts<ClickhouseFact, ClickhouseParts>> {
    let mut sources = std::collections::BTreeMap::new();
    for row in rows {
        *sources.entry(row.source.as_str().to_owned()).or_insert(0) += 1;
    }
    let source = SavedRead::<Infallible> {
        target: DatabaseIdentity::server(crate::ID, "demo", "db.example.test", 8443, Some("node".into())).into(),
        partition: SourcePartition::Target,
        source: CLICKHOUSE_OPERATIONAL_SOURCE.into(),
        snapshot: StateSnapshotDescription {
            dataset: Operational,
            observed_from: AT.into(),
            observed_until: AT.into(),
            records: rows.len() as u32,
            sources: sources.into_iter().map(|(name, found)| StateSourceCoverage::collected(name, found)).collect(),
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    };
    let identity = CaptureIdentity { observation_id: "0f0e0d0c-0b0a-4908-8706-050403020100".into(), revision: None };
    system_tables(&SavedCapture {
        identity: &identity,
        source: &source,
        scope: None,
        settings: &[],
        statements: None,
        before: None,
        rows: rows.iter().enumerate().collect(),
        complete: true,
    })
}

#[test]
fn a_saved_read_of_the_system_tables_gives_its_statements_and_its_troubles_to_the_scan() {
    let rows =
        [failed_insert(), family("41", "INSERT INTO events SELECT 1"), full_disk(), family("42", "SELECT 1")].map(row);
    let parts = scan(&rows).unwrap();

    let workload = parts.workload.unwrap();
    assert_eq!(workload.workload.queries.iter().map(|query| &*query.id).collect::<Vec<_>>(), ["41", "42"]);
    assert_eq!(workload.costs.iter().map(|(position, _)| *position).collect::<Vec<_>>(), [0, 1]);
    // Each statement and each trouble leads back to its own row.
    let statements: Vec<_> = parts.statements.iter().map(|one| (&*one.id, one.row)).collect();
    assert_eq!(statements, [("41", 1), ("42", 3)]);
    let DefinitionPayload::Available { text, .. } = &parts.statements[0].sql else { panic!("no text") };
    assert_eq!(text, "INSERT INTO events SELECT ?");
    let points: Vec<_> = rows.iter().map(|row| row.fact.observation().unwrap()).collect();
    let about = [(points[0].incident_subject().unwrap(), 0), (measured_disk(points[2]).unwrap(), 2)];
    assert_eq!(parts.about, about);
    let observed: Vec<_> = parts.observed.iter().map(|one| (one.source, one.fact.observation().unwrap())).collect();
    assert_eq!(observed, points.into_iter().map(|point| (SCAN_OBSERVATION_SOURCE, point)).collect::<Vec<_>>());
}

/// The checks ask for the timings of files, whatever the engine calls its read.
#[test]
fn the_minutes_of_a_node_say_how_long_its_local_disks_took_to_answer() {
    let minute = |at: &str, disk_reads, disk_read_us| {
        ClickHouseObservation::ActivityMinute(ClickHouseActivityMinute {
            node: "node".into(),
            database: "demo".into(),
            minute: moment(at) / 1_000_000,
            running_queries: 1,
            merges: 0,
            mutations: 0,
            replica_fetches: 0,
            disk_reads,
            disk_read_us,
            disk_read_bytes: disk_reads * 65_536,
        })
    };
    let rows = [
        row(full_disk()),
        row(minute("2026-01-02T03:02:00Z", 900, 27_000_000)),
        row(minute("2026-01-02T03:03:00Z", 600, 18_000_000)),
    ];
    let parts = scan(&rows).unwrap();
    let ScanSources::AsReadAnd(outcomes) = &parts.sources else { panic!("the checks know the timings by their name") };
    let [timings] = outcomes.as_slice() else { panic!("{outcomes:?}") };
    assert_eq!((timings.source.as_str(), timings.state), (DISK_TIMINGS.name, SourceState::Collected));
    let [disks] = parts.pressure.as_ref().unwrap().files.as_slice() else { panic!("{:?}", parts.pressure) };
    assert_eq!((disks.reads, disks.avg_read_ms()), (1_500.0, Some(30.0)));
    // The finding rests on every minute.
    let subject = culprit_check_kit::storage::storage_rows("", [(0, disks)]).remove(0).0;
    let rows: Vec<_> = parts.about.iter().filter(|(about, _)| *about == subject).map(|(_, row)| *row).collect();
    assert_eq!(rows, [1, 2]);

    let without = scan(&[row(full_disk())]).unwrap();
    assert!(without.pressure.is_none() && matches!(&without.sources, ScanSources::AsReadAnd(more) if more.is_empty()));
}

#[test]
fn a_row_of_another_node_or_with_another_key_refuses_the_whole_read() {
    let mut elsewhere = failed_insert();
    let ClickHouseObservation::Failure(failure) = &mut elsewhere else { unreachable!() };
    failure.node = "another node".into();
    assert!(scan(&[row(full_disk()), row(elsewhere)]).is_err());
    let renamed = Row { key: "another key".into(), ..row(failed_insert()) };
    assert!(scan(&[renamed]).is_err());
    assert!(scan(&[row(failed_insert()), row(failed_insert())]).is_err(), "one failure can't count twice");
}
