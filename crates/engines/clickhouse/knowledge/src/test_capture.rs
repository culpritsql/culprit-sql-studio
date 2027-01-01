//! One saved read of the system tables shared by scan, finding and incident tests.

use crate::evidence::{
    CLICKHOUSE_OPERATIONAL_SOURCE, ClickHouseDiskSpace, ClickHouseFailure, ClickHouseObservation, ClickHousePartLimit,
    ClickHouseQueryFamily, ClickHouseQueryResources, ClickhouseFact,
};
use culprit_model::{
    ClientName, DatabaseIdentity, MeasurementScope, SourceContinuity, StateSourceCoverage,
    plan::{ActivityClient, DefinitionPayload},
};
use culprit_protocol::{
    DatasetFields::Operational,
    ObservedSample, ObservedSourceId, SourcePartition, StateSnapshotDescription,
    own_rows::{Lends, SharedBody, StoredRow, test_support::SavedRead},
};
use std::convert::Infallible;

const AT: &str = "2026-01-02T03:04:00Z";
const AN_HOUR_BEFORE: &str = "2026-01-02T02:04:00Z";

pub(crate) struct Row {
    pub(crate) source: ObservedSourceId,
    pub(crate) key: String,
    pub(crate) fact: ClickhouseFact,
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

pub(crate) fn row(point: ClickHouseObservation) -> Row {
    let (source, key) = (point.source_name(), point.identity().key().unwrap());
    Row { source: ObservedSourceId::new(source), key, fact: ClickhouseFact::Observation(Box::new(point)) }
}

pub(crate) fn moment(at: &str) -> i64 {
    culprit_model::parse_utc_instant(at).unwrap().timestamp_micros()
}

pub(crate) fn family(id: &str, text: &str) -> ClickHouseObservation {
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
        parts: vec![],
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

pub(crate) fn failed_insert() -> ClickHouseObservation {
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

pub(crate) fn full_disk() -> ClickHouseObservation {
    ClickHouseObservation::DiskSpace(ClickHouseDiskSpace {
        node: "node".into(),
        database: "demo".into(),
        observed_us: moment(AT),
        disk: "default".into(),
        available_bytes: 5,
        total_bytes: 100,
    })
}

/// A table that is near the number of parts from which on it refuses inserts.
pub(crate) fn crowded_table() -> ClickHouseObservation {
    ClickHouseObservation::PartLimit(ClickHousePartLimit {
        node: "node".into(),
        database: "demo".into(),
        observed_us: moment(AT),
        table: "events".into(),
        partition_id: "all".into(),
        active_parts: 2_900,
        bytes_on_disk: 1 << 30,
        slows_from: 1_000,
        refuses_from: 3_000,
        largest_average_bytes: 1 << 30,
    })
}

/// A statement that wrote so much, and one of its runs, whose user has the same name.
pub(crate) fn writer(id: &str, table: &str, bytes: u64) -> ClickHouseObservation {
    let mut family = serde_json::to_value(family(id, "INSERT INTO events SELECT 1")).unwrap();
    family["observation"]["resources"]["bytes_written"] = bytes.into();
    family["observation"]["resources"]["examples"] = serde_json::json!([{
        "focus": { "node": "node", "database": "demo", "query_id": id, "started_us": 1, "ended_us": 2 },
        "family": id, "outcome": "QueryFinish", "exception_code": 0, "query_duration_ms": 0, "read_rows": 0,
        "read_bytes": 0, "written_rows": 1, "written_bytes": bytes, "memory_usage": 0, "profile": {},
        "tables": [table], "client": { "user": id },
    }]);
    serde_json::from_value(family).unwrap()
}

/// A task in the queue of replica r1 of `demo.events`, with the replica that it comes from.
pub(crate) fn task_of(created_seconds: u64, source: Option<&str>) -> ClickHouseObservation {
    serde_json::from_value(serde_json::json!({ "kind": "replication-task", "observation": {
        "node": "node", "database": "demo", "table": "events", "replica_name": "r1", "node_name": "queue-0000000001",
        "type": "GET_PART", "source_replica": source, "num_tries": 0, "num_postponed": 0,
        "created_seconds": created_seconds, "attempted_seconds": 0, "has_exception": 0,
    } }))
    .unwrap()
}

/// A statement that had so many milliseconds of a node's threads and made so many parts, of what all statements had. With
/// 100 and more it's one that still runs.
pub(crate) fn node_statement(number: u64, user: &str, had: [u64; 2], of_all: [u64; 2]) -> ClickHouseObservation {
    let work =
        |[threads_ms, new_parts]: [u64; 2]| serde_json::json!({ "threads_ms": threads_ms, "new_parts": new_parts });
    let kind = if number < 100 { "node-statement" } else { "running-statement" };
    serde_json::from_value(serde_json::json!({ "kind": kind, "observation": {
        "node": "node", "database": "demo", "family": (number % 100).to_string(), "client": { "user": user },
        "from_us": 1_000_000 + number, "until_us": 9_000_000 + number, "runs": 1, "work": work(had),
        "of_all": work(of_all),
        "sample": DefinitionPayload::sql_with_grammar("SELECT 1", culprit_clickhouse_portable::PROFILE.grammar()),
    } }))
    .unwrap()
}

/// Who stopped this table from sending its rows. The run has the name of its user.
pub(crate) fn sending_stop(table: &str, user: &str) -> ClickHouseObservation {
    let grammar = culprit_clickhouse_portable::PROFILE.grammar();
    serde_json::from_value(serde_json::json!({ "kind": "sending-stop", "observation": {
        "node": "node", "database": "demo", "table": table, "query_id": user, "started_us": 1, "ended_us": 2,
        "family": "7", "client": { "user": user },
        "sample": DefinitionPayload::sql_with_grammar("SYSTEM STOP DISTRIBUTED SENDS", grammar),
    } }))
    .unwrap()
}

pub(crate) fn saved(rows: &[Row]) -> SavedRead<Infallible> {
    let mut sources = std::collections::BTreeMap::new();
    for row in rows {
        *sources.entry(row.source.as_str().to_owned()).or_insert(0) += 1;
    }
    SavedRead {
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
    }
}

/// A text whose checksum belongs to another one.
pub(crate) fn exchanged_text() -> DefinitionPayload {
    let text = |sql| {
        serde_json::to_value(DefinitionPayload::sql_with_grammar(sql, culprit_clickhouse_portable::PROFILE.grammar()))
            .unwrap()
    };
    let mut exchanged = text("SELECT 1");
    exchanged["sha256"] = text("SELECT a FROM b")["sha256"].clone();
    serde_json::from_value(exchanged).unwrap()
}

/// A new name is cut, so only a stored one can be longer.
pub(crate) fn too_long_a_name() -> ActivityClient {
    serde_json::from_value(serde_json::json!({ "user": "a".repeat(ClientName::MOST_BYTES + 1) })).unwrap()
}
