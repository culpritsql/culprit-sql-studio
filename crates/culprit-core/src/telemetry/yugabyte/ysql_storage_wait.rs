//! Positive request-level evidence from YugabyteDB's local active-session-history samples.
use super::ysql_operational_node;
use crate::MeasurementScope;
use crate::telemetry::{CollectionDescription, NativeCounterSet, SnapshotDataset};
use culprit_model::{NativeIdentity, ObservationBounds};
use culprit_protocol::{SourcePartition, TelemetryStream};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

pub const YSQL_ASH_SOURCE: &str = "yb_active_session_history";
const MIN_SAMPLE_SPAN_SECONDS: i64 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
pub enum YsqlStorageOperation {
    Read,
    Write,
}

impl YsqlStorageOperation {
    pub fn from_sample(component: &str, kind: &str, event: &str) -> Option<Self> {
        match (component, kind, event) {
            ("YSQL", "RPCWait", "TableRead") => Some(Self::Read),
            ("YSQL", "RPCWait", "TableWrite") => Some(Self::Write),
            _ => None,
        }
    }

    fn event(self) -> &'static str {
        match self {
            Self::Read => "TableRead",
            Self::Write => "TableWrite",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
pub struct YsqlStorageRequest {
    pub node: String,
    pub database_oid: u32,
    pub query_id: String,
    pub request_id: String,
    pub operation: YsqlStorageOperation,
}

impl YsqlStorageRequest {
    pub(crate) fn is_valid(&self) -> bool {
        crate::engines::ysql_node_member(&self.node).is_some()
            && self.database_oid > 0
            && self.query_id.parse::<i64>().is_ok_and(|n| !(0..=12).contains(&n) && n.to_string() == self.query_id)
            && crate::telemetry::replication::native_guid(&self.request_id)
            && self.request_id.bytes().all(|b| !b.is_ascii_uppercase())
            && self.request_id.bytes().any(|b| !matches!(b, b'-' | b'0'))
    }

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new(&self.request_id)
            .qualified("node", &self.node)
            .qualified("database_oid", self.database_oid.to_string())
            .qualified("query-id", &self.query_id)
            .qualified("storage-event", self.operation.event())
    }

    pub fn title(&self) -> String {
        match self.operation {
            YsqlStorageOperation::Read => {
                crate::t!("incident.ysql.storage.read", query = &self.query_id, node = &self.node)
            }
            YsqlStorageOperation::Write => {
                crate::t!("incident.ysql.storage.write", query = &self.query_id, node = &self.node)
            }
        }
    }
}

/// Three separate native sampling instants. Parallel tasks in one sample cannot establish persistence.
pub struct YsqlStorageWaitEvidence {
    pub request: YsqlStorageRequest,
    pub samples: [String; 3],
    pub transaction_conflict: bool,
}

impl YsqlStorageWaitEvidence {
    fn is_valid(&self) -> bool {
        let [first, middle, last] =
            self.samples.each_ref().map(|at| crate::telemetry::identity::parse_utc_instant(at).ok());
        self.request.is_valid()
            && matches!((first, middle, last), (Some(a), Some(b), Some(c))
            if a < b && b < c && c - a >= chrono::Duration::seconds(MIN_SAMPLE_SPAN_SECONDS))
    }

    pub fn observation(&self, from: &str, until: &str) -> Option<crate::Observation> {
        if !self.is_valid() || !self.in_window(from, until) {
            return None;
        }
        let mut properties = BTreeMap::from([
            ("observation-kind".into(), "sampled-storage-request".into()),
            ("requested-start".into(), from.into()),
            ("requested-end".into(), until.into()),
            ("first-sample".into(), self.samples[0].clone()),
            ("middle-sample".into(), self.samples[1].clone()),
            ("last-sample".into(), self.samples[2].clone()),
        ]);
        if self.transaction_conflict {
            properties.insert("coincident-tserver-event".into(), "ConflictResolution_WaitOnConflictingTxns".into());
        }
        let point = NativeCounterSet {
            identity: self.request.identity(),
            scope: MeasurementScope::Node,
            counters: vec![],
            ratios: vec![],
            ratio_gaps: vec![],
            properties,
        };
        Some(crate::Observation::sample(
            YSQL_ASH_SOURCE,
            point.key().ok()?,
            crate::ObservationBody::CounterSet(Box::new(point)),
        ))
    }

    fn in_window(&self, from: &str, until: &str) -> bool {
        let parse = crate::telemetry::identity::parse_utc_instant;
        matches!((parse(from), parse(until), parse(&self.samples[0]), parse(&self.samples[2])),
            (Ok(from), Ok(until), Ok(first), Ok(last)) if from <= first && last < until && until - from <= chrono::Duration::minutes(5))
    }

    pub fn from_original(header: &CollectionDescription, row: &crate::Observation) -> Option<Self> {
        let crate::ObservationBody::CounterSet(point) = &row.body else { return None };
        let node = ysql_operational_node(&header.source)?;
        let fields = &point.properties;
        if row.source != YSQL_ASH_SOURCE
            || header.target.engine() != crate::engine_ids::YUGABYTE
            || header.target.database().is_none()
            || header.partition != SourcePartition::Target
            || point.scope != MeasurementScope::Node
            || fields.get("observation-kind")? != "sampled-storage-request"
            || point.identity.qualifiers.get("node")? != node
        {
            return None;
        }
        let qualifiers = &point.identity.qualifiers;
        let evidence = Self {
            request: YsqlStorageRequest {
                node: node.into(),
                database_oid: qualifiers.get("database_oid")?.parse().ok()?,
                query_id: qualifiers.get("query-id")?.clone(),
                request_id: point.identity.id.clone(),
                operation: YsqlStorageOperation::from_sample("YSQL", "RPCWait", qualifiers.get("storage-event")?)?,
            },
            samples: [
                fields.get("first-sample")?.clone(),
                fields.get("middle-sample")?.clone(),
                fields.get("last-sample")?.clone(),
            ],
            transaction_conflict: fields.contains_key("coincident-tserver-event"),
        };
        let from = fields.get("requested-start")?;
        let until = fields.get("requested-end")?;
        let snapshot = header.observation.snapshot()?;
        if snapshot.dataset != SnapshotDataset::Operational
            || !snapshot.accepts(TelemetryStream::OperationalSamples, &row.source)
            || !ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)?.contains(until)
            || evidence.observation(from, until)?.ne(row)
        {
            return None;
        }
        Some(evidence)
    }

    pub fn explanation(&self) -> String {
        let observed = crate::t!(
            "incident.ysql.storage.samples",
            request = &self.request.request_id,
            first = &self.samples[0],
            middle = &self.samples[1],
            last = &self.samples[2]
        );
        if self.transaction_conflict {
            format!("{} {}", observed, crate::t!("incident.ysql.storage.conflict"))
        } else {
            observed
        }
    }
}
