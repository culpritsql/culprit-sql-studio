//! What the collector saves about the nodes of a YugabyteDB cluster.
use super::{CollectionDescription, SnapshotDataset, SourceObservation, StateSnapshotDescription, TelemetryRecord};
use culprit_core::Observation;
use culprit_model::{
    DatabaseIdentity, MeasurementScope, NativeIdentity, SourceContinuity, SourceFailure, SourceState,
    coverage::StateSourceCoverage,
    native_counters::{CounterUnit, MeasurementValue, NativeCounterSample, NativeCounterSet},
};
use culprit_portable_roster::engine_ids::YUGABYTE;
use culprit_protocol::SourcePartition;
use culprit_yugabyte_knowledge::evidence::{YB_SERVERS_METRICS_SOURCE, ysql_operational_source};

pub const NODE: &str = "0123456789abcdef0123456789abcdef";
pub const OTHER_NODE: &str = "0123456789abcdef0123456789abcdea";

/// A node with the memory that it had available of its 16 GB, and the part of its CPU that was in use.
pub struct Node(pub &'static str, pub u64, pub f64);

/// A complete reading of one node.
pub fn one_node_original() -> (CollectionDescription, Vec<TelemetryRecord>) {
    node_reading(["2020-01-01T12:00:00Z", "2020-01-01T12:00:01Z"], Ok(&[Node(NODE, 1 << 30, 0.875)]))
}

/// One capture of the node to which the collector was connected. It says of all of them what they had left, or why the login
/// couldn't read that.
pub fn node_reading(
    [observed_from, observed_until]: [&str; 2],
    nodes: Result<&[Node], SourceFailure>,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (rows, failure) = match nodes {
        Ok(nodes) => (nodes.iter().map(row).collect::<Vec<_>>(), None),
        Err(failure) => (Vec::new(), Some(failure)),
    };
    let records = u32::try_from(rows.len()).unwrap();
    let mut read = StateSourceCoverage::collected(YB_SERVERS_METRICS_SOURCE.into(), records);
    if failure.is_some() {
        read = StateSourceCoverage { state: SourceState::Unavailable, complete_scope: false, ..read };
    }
    let source = CollectionDescription {
        target: DatabaseIdentity::server(YUGABYTE, "app", "yb.example.invalid", 5433, None).into(),
        partition: SourcePartition::Target,
        source: ysql_operational_source(NODE),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: observed_from.into(),
            observed_until: observed_until.into(),
            records,
            sources: vec![read.with_failure(failure)],
        }),
    };
    (source, rows)
}

fn row(Node(name, available, busy): &Node) -> TelemetryRecord {
    let (unit, scope, source) = (CounterUnit::Bytes, MeasurementScope::Node, YB_SERVERS_METRICS_SOURCE);
    let bytes = |key, bytes| NativeCounterSample::gauge(key, bytes, unit, scope, source, key);
    let share = |key, share| NativeCounterSample {
        value: MeasurementValue::Real(share),
        ..NativeCounterSample::gauge(key, 0, CounterUnit::Ratio, scope, source, key)
    };
    let counters = NativeCounterSet {
        ratios: vec![],
        ratio_gaps: vec![],
        identity: NativeIdentity::new(*name).qualified("node", *name),
        scope,
        counters: vec![
            share("cpu-user-fraction", *busy),
            share("cpu-system-fraction", 0.0),
            bytes("host-memory-total", 16 << 30),
            bytes("host-memory-available", *available),
        ],
        properties: [("available".to_owned(), "true".to_owned())].into(),
    };
    TelemetryRecord::Operational(Observation::from_counters(source, counters).unwrap())
}
