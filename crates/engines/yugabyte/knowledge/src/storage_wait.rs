//! Positive request-level evidence from original local active-session-history samples.
use culprit_model::{MeasurementScope, NativeIdentity, native_counters::NativeCounterSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;
pub const YSQL_ASH_SOURCE: &str = "yb_active_session_history";
const MIN_SAMPLE_SPAN_SECONDS: i64 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model)]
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
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model)]
pub struct YsqlStorageRequest {
    pub node: String,
    pub database_oid: u32,
    pub query_id: String,
    pub request_id: String,
    pub operation: YsqlStorageOperation,
}

impl YsqlStorageRequest {
    pub fn is_valid(&self) -> bool {
        crate::statements::node_member(&self.node).is_some()
            && self.database_oid > 0
            && self.query_id.parse::<i64>().is_ok_and(|n| !(0..=12).contains(&n) && n.to_string() == self.query_id)
            && culprit_model::identity::native_guid(&self.request_id)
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
                culprit_model::t!("incident.ysql.storage.read", query = &self.query_id, node = &self.node)
            }
            YsqlStorageOperation::Write => {
                culprit_model::t!("incident.ysql.storage.write", query = &self.query_id, node = &self.node)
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
            self.samples.each_ref().map(|at| culprit_model::wire_leaves::parse_utc_instant(at).ok());
        self.request.is_valid()
            && matches!((first, middle, last), (Some(a), Some(b), Some(c))
            if a < b && b < c && c - a >= chrono::Duration::seconds(MIN_SAMPLE_SPAN_SECONDS))
    }

    pub fn counters(&self, from: &str, until: &str) -> Option<NativeCounterSet> {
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
        point.key().ok()?;
        Some(point)
    }

    fn in_window(&self, from: &str, until: &str) -> bool {
        let parse = culprit_model::wire_leaves::parse_utc_instant;
        matches!((parse(from), parse(until), parse(&self.samples[0]), parse(&self.samples[2])),
            (Ok(from), Ok(until), Ok(first), Ok(last)) if from <= first && last < until && until - from <= chrono::Duration::minutes(5))
    }

    pub fn explanation(&self) -> String {
        let observed = culprit_model::t!(
            "incident.ysql.storage.samples",
            request = &self.request.request_id,
            first = &self.samples[0],
            middle = &self.samples[1],
            last = &self.samples[2]
        );
        if self.transaction_conflict {
            format!("{} {}", observed, culprit_model::t!("incident.ysql.storage.conflict"))
        } else {
            observed
        }
    }
}
