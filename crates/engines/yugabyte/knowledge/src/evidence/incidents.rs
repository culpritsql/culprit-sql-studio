use crate::diagnostic_incident::{YugabyteDiagnosticIncident, YugabyteIncidentFamily};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::{
    Counter, MeasurementScope, NativeIdentity, ObservationBounds,
    derived_diagnosis::DerivedPartKind,
    format, message,
    native_counters::{CounterNature, CounterUnit, NativeCounterSet},
};
use culprit_protocol::{
    CollectionTarget, NativeRecordIdentity, SourcePartition,
    derived_diagnosis::responsibility::{PartEvidence, PartName},
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::{Asks, First, Opener},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::YB_SERVERS_METRICS_SOURCE;

pub fn incident_measurement(
    target: &CollectionTarget,
    partition: &SourcePartition,
    source: &str,
) -> Option<MeasurementScope> {
    (target.database().is_some_and(|database| database.engine == culprit_yugabyte_portable::ID)
        && *partition == SourcePartition::Target
        && super::ysql_operational_node(source).is_some())
    .then_some(MeasurementScope::Node)
}

/// A tablet server has no memory left.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = culprit_yugabyte_portable::ID)]
pub struct FullNode {
    pub node: String,
    /// The bytes that it had taken and those that it may take.
    pub used: Counter,
    pub limit: Counter,
}

impl DeclaredCase for FullNode {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: &[Opener::Read(
            "yugabyte.operational",
            First::Sorted("CASE WHEN (metrics->>'tserver_root_memory_consumption')"),
        )],
        asks: Asks::OwnReport,
        limit: IncidentLimit::Once("the node refuses requests to keep its memory"),
        responsible: crate::who::MEMORY_LIMIT,
        // The metric is the hard limit of the root of all memory of the tablet server.
        names: &[Names::Part {
            kind: DerivedPartKind::ServiceLimit,
            shown_by: PartEvidence::ReachedLimit,
            name: |case| {
                let [limit, used] = [case.limit, case.used].map(|bytes| format::bytes(bytes.get() as f64));
                Some(PartName::new("tserver_root_memory_limit").at(limit).reached(used))
            },
        }],
        // YSQL can be started again by itself, and the tablet server goes on with its memory.
        over: IncidentRecovery::Listed(AfterRestart::GoesOn),
        shown_by: |case| {
            let is_full = case.limit.get() > 0 && case.used >= case.limit;
            (is_full && crate::statements::node_member(&case.node).is_some()).then(Extent::default)
        },
        words: CaseWords {
            title: |case| message!("incident.native.tserver.limit", node = &case.node),
            next_step: |_| message!("incident.native.tserver.next"),
            verify: |_| message!("incident.native.tserver.verify"),
        },
    };
}

impl IncidentCase for FullNode {
    type Incident = YugabyteDiagnosticIncident;

    fn family(&self) -> YugabyteIncidentFamily {
        YugabyteIncidentFamily::Operational
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(YB_SERVERS_METRICS_SOURCE)
    }

    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity) && has_metrics_of(&self.node, identity)
    }

    /// It uses more and less while it is full.
    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![&self.node])
    }
}

/// A peer returned by the YSQL connection has its own node and read clocks.
pub fn node_at_hard_limit(counters: &NativeCounterSet, captured_from: &str, captured_until: &str) -> Option<FullNode> {
    let (node, used, limit) = node_memory(counters, captured_from, captured_until)?;
    (used >= limit).then(|| FullNode { node: node.into(), used: Counter::new(used), limit: Counter::new(limit) })
}

/// Whether the node measured its memory again and is below its limit.
pub fn node_below_hard_limit(counters: &NativeCounterSet, captured_from: &str, captured_until: &str) -> bool {
    node_memory(counters, captured_from, captured_until).is_some_and(|(_, used, limit)| used < limit)
}

/// The name of the row with the metrics of this node.
fn metrics_of(node: &str) -> NativeIdentity {
    NativeIdentity::new(node).qualified("node", node)
}

/// Whether it is the row with the metrics of this node.
fn has_metrics_of(node: &str, row: &NativeRecordIdentity) -> bool {
    matches!(row, NativeRecordIdentity::Operational { key, .. } if metrics_of(node).key().as_ref().ok() == Some(key))
}

/// The node, what it uses, and its limit.
fn node_memory<'a>(
    counters: &'a NativeCounterSet,
    captured_from: &str,
    captured_until: &str,
) -> Option<(&'a str, u64, u64)> {
    let node = counters.identity.id.as_str();
    crate::statements::node_member(node)?;
    let bounds = ObservationBounds::new(captured_from, captured_until)?;
    let from = counters.properties.get("observed-from")?;
    let until = counters.properties.get("observed-until")?;
    ObservationBounds::new(from, until)?;
    if counters.scope != MeasurementScope::Node
        || counters.identity != metrics_of(node)
        || counters.properties.get("available")? != "true"
        || counters.properties.get("shared-host")? != "true"
        || !bounds.contains(from)
        || !bounds.contains(until)
        || counters.properties.contains_key("tserver-root-hard-limit")
    {
        return None;
    }
    let gauge = |key, name| {
        counters.sample(key, YB_SERVERS_METRICS_SOURCE, name, CounterUnit::Bytes, CounterNature::Gauge)?.value.integer()
    };
    let used = gauge("tserver-root-tracked-bytes", "tracked")?;
    let limit = gauge("tserver-root-hard-limit", "hard_limit")?;
    (limit > 0).then_some((node, used, limit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operational_fixture::{FROM, NODE, UNTIL, gauges};

    #[test]
    fn a_hard_limit_incident_needs_a_qualified_node_clock_and_two_exact_gauges() {
        for (used, limit, expected) in [
            (Some(u64::MAX), Some(u64::MAX), Some(NODE)),
            (Some(0), Some(1), None),
            (Some(1), Some(0), None),
            (Some(1), None, None),
            (None, Some(1), None),
            (Some(1), Some(1), Some(NODE)),
        ] {
            let sample = gauges(NODE, used, limit);
            let full = node_at_hard_limit(&sample, FROM, UNTIL);
            assert_eq!(
                full.map(|full| (full.node, full.used.get(), full.limit.get())),
                expected.map(|node: &str| { (node.to_owned(), used.unwrap(), limit.unwrap()) })
            );
        }
        let mut sample = gauges(NODE, Some(1), Some(1));
        assert_eq!(node_at_hard_limit(&sample, FROM, FROM), None);
        sample.counters[0].unit = CounterUnit::Count;
        assert_eq!(node_at_hard_limit(&sample, FROM, UNTIL), None);
    }

    #[test]
    fn a_node_is_full_only_at_a_limit_that_it_has() {
        let is_full = |node: &str, used, limit| {
            let node = FullNode { node: node.into(), used: Counter::new(used), limit: Counter::new(limit) };
            (FullNode::KIND.shown_by)(&node).is_some()
        };
        assert!(is_full(NODE, 8, 8));
        assert!(is_full(NODE, 9, 8));
        assert!(!is_full(NODE, 7, 8));
        assert!(!is_full(NODE, 0, 0));
        assert!(!is_full("tablet-server-1", 8, 8), "no node has such a name");
    }
}
