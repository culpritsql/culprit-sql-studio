//! A saved operational capture, shared between the incident and scan readers.
use crate::capture_dataset::YugabyteCaptureDataset;
use crate::evidence::{
    YB_SERVERS_METRICS_SOURCE, YB_TERMINATED_QUERIES_SOURCE, YsqlTerminationObservation, YugabyteFact, rows::FactIn,
    ysql_operational_source,
};
use culprit_model::{
    DatabaseIdentity, MeasurementScope, NativeIdentity, SourceContinuity, StateSourceCoverage,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
    resources::SequenceCapacity,
};
use culprit_protocol::{
    DatasetFields, ObservedSample, ObservedSourceId, SourcePartition, StateSnapshotDescription,
    own_rows::{HostRow, Lends, LendsMut, SharedBody, StoredRow, test_support::SavedRead},
    saved_scan::SavedRow,
};
use culprit_yugabyte_portable::reports::TerminationReason;
use std::convert::Infallible;

pub const NODE: &str = "aaaaaaaa111122223333bbbbbbbbbbbb";
pub const OTHER: &str = "cccccccc111122223333dddddddddddd";
pub const FROM: &str = "2026-01-03T00:05:00Z";
pub const UNTIL: &str = "2026-01-03T00:05:01Z";

pub fn source(sources: Vec<StateSourceCoverage>) -> SavedRead<YugabyteCaptureDataset> {
    SavedRead {
        target: DatabaseIdentity::server(culprit_yugabyte_portable::ID, "shop", "db.example.test", 5433, None).into(),
        partition: SourcePartition::Target,
        source: ysql_operational_source(NODE),
        snapshot: StateSnapshotDescription {
            dataset: DatasetFields::Operational,
            observed_from: FROM.into(),
            observed_until: UNTIL.into(),
            records: sources.iter().map(|one| one.records).sum(),
            sources,
        },
        continuity: SourceContinuity::Unverified,
        bare: true,
    }
}

pub fn gauges(node: &str, used: Option<u64>, limit: Option<u64>) -> NativeCounterSet {
    NativeCounterSet {
        identity: NativeIdentity::new(node).qualified("node", node),
        scope: MeasurementScope::Node,
        properties: [
            ("observed-from".into(), FROM.into()),
            ("observed-until".into(), UNTIL.into()),
            ("available".into(), "true".into()),
            ("shared-host".into(), "true".into()),
        ]
        .into(),
        counters: [("tserver-root-tracked-bytes", "tracked", used), ("tserver-root-hard-limit", "hard_limit", limit)]
            .into_iter()
            .filter_map(|(key, name, value)| {
                Some(NativeCounterSample::gauge(
                    key,
                    value?,
                    CounterUnit::Bytes,
                    MeasurementScope::Node,
                    YB_SERVERS_METRICS_SOURCE,
                    name,
                ))
            })
            .collect(),
        ratios: vec![],
        ratio_gaps: vec![],
    }
}

#[derive(Clone, PartialEq)]
pub struct Row {
    pub source: ObservedSourceId,
    pub key: String,
    pub counters: Option<NativeCounterSet>,
    fact: Option<Box<FactIn<Self>>>,
}

impl Row {
    pub fn counters(source: &str, point: NativeCounterSet) -> Self {
        Self { source: ObservedSourceId::new(source), key: point.key().unwrap(), counters: Some(point), fact: None }
    }

    pub fn memory(node: &str, used: u64, limit: u64) -> Self {
        let point = gauges(node, Some(used), Some(limit));
        Self::counters(YB_SERVERS_METRICS_SOURCE, point)
    }

    pub fn ended(reason: TerminationReason, emitter: &str) -> Self {
        let point = YsqlTerminationObservation {
            node: NODE.into(),
            database_oid: 1,
            emitter_node: Some(emitter.into()),
            query_id: Some("-42".into()),
            started_at: Some("2026-01-03T00:01:00Z".into()),
            ended_at: "2026-01-03T00:04:30Z".into(),
            reason,
            history_complete: false,
        };
        Self {
            source: ObservedSourceId::new(YB_TERMINATED_QUERIES_SOURCE),
            key: point.key().unwrap(),
            counters: None,
            fact: Some(Box::new(YugabyteFact::Termination(Box::new(point)))),
        }
    }
}

impl StoredRow for Row {
    fn sample(&self) -> ObservedSample<'_> {
        ObservedSample::plain(&self.source, &self.key, MeasurementScope::Node)
    }
    fn is_valid(&self) -> bool {
        StoredRow::sample(self).is_valid()
    }
    fn shared_body(&self) -> Option<SharedBody<'_>> {
        self.counters.as_ref().map(SharedBody::Counters)
    }
}

impl SavedRow for Row {
    fn sample(&self) -> ObservedSample<'_> {
        StoredRow::sample(self)
    }
    fn counters(&self) -> Option<&NativeCounterSet> {
        self.counters.as_ref()
    }
    fn sequence(&self) -> Option<&SequenceCapacity> {
        None
    }
}

impl HostRow for Row {
    type Session = Infallible;
    type Lock = Infallible;
    type Source = SavedRead<YugabyteCaptureDataset>;
    fn rename(&mut self, key: String) {
        self.key = key;
    }
}

impl Lends<FactIn<Self>> for Row {
    fn lend(&self) -> Option<&FactIn<Self>> {
        self.fact.as_deref()
    }
}
impl LendsMut<FactIn<Self>> for Row {
    fn lend_mut(&mut self) -> Option<&mut FactIn<Self>> {
        self.fact.as_deref_mut()
    }
}
