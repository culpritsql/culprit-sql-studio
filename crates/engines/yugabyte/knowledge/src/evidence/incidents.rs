use std::collections::BTreeMap;

use culprit_model::{MeasurementScope, NativeIdentity, ObservationBounds};
use culprit_protocol::{CollectionTarget, SourcePartition};

use super::YB_SERVERS_METRICS_SOURCE;

pub fn owns_operational_source(target: &CollectionTarget, partition: &SourcePartition, source: &str) -> bool {
    target.database().is_some_and(|database| database.engine == culprit_yugabyte_portable::ID)
        && *partition == SourcePartition::Target
        && super::ysql_operational_node(source).is_some()
}

pub struct TrackedMemoryOriginal<'a> {
    pub identity: &'a NativeIdentity,
    pub scope: MeasurementScope,
    pub properties: &'a BTreeMap<String, String>,
    pub captured_from: &'a str,
    pub captured_until: &'a str,
}

impl<'a> TrackedMemoryOriginal<'a> {
    /// A peer returned by the YSQL connection has its own node and read clocks.
    pub fn node_at_hard_limit(
        &self,
        gauge_bytes: impl Fn(&str, &str, &str, MeasurementScope) -> Option<u64>,
    ) -> Option<&'a str> {
        let node = self.identity.id.as_str();
        crate::statements::node_member(node)?;
        let bounds = ObservationBounds::new(self.captured_from, self.captured_until)?;
        let from = self.properties.get("observed-from")?;
        let until = self.properties.get("observed-until")?;
        ObservationBounds::new(from, until)?;
        if self.scope != MeasurementScope::Node
            || *self.identity != NativeIdentity::new(node).qualified("node", node)
            || self.properties.get("available")? != "true"
            || self.properties.get("shared-host")? != "true"
            || !bounds.contains(from)
            || !bounds.contains(until)
            || self.properties.contains_key("tserver-root-hard-limit")
        {
            return None;
        }
        let gauge = |key, name| gauge_bytes(key, name, YB_SERVERS_METRICS_SOURCE, self.scope);
        let used = gauge("tserver-root-tracked-bytes", "tracked")?;
        let limit = gauge("tserver-root-hard-limit", "hard_limit")?;
        (limit > 0 && used >= limit).then_some(node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hard_limit_incident_needs_a_qualified_node_clock_and_two_exact_gauges() {
        const NODE: &str = "aaaaaaaa111122223333bbbbbbbbbbbb";
        const FROM: &str = "2026-01-03T00:00:00Z";
        const UNTIL: &str = "2026-01-03T00:00:01Z";
        let identity = NativeIdentity::new(NODE).qualified("node", NODE);
        let properties = BTreeMap::from([
            ("observed-from".into(), FROM.into()),
            ("observed-until".into(), UNTIL.into()),
            ("available".into(), "true".into()),
            ("shared-host".into(), "true".into()),
        ]);
        let original = TrackedMemoryOriginal {
            identity: &identity,
            properties: &properties,
            scope: MeasurementScope::Node,
            captured_from: FROM,
            captured_until: UNTIL,
        };
        let gauges = |used, limit| {
            move |key: &str, native: &str, source: &str, scope| {
                assert_eq!(source, YB_SERVERS_METRICS_SOURCE);
                assert_eq!(scope, MeasurementScope::Node);
                match (key, native) {
                    ("tserver-root-tracked-bytes", "tracked") => used,
                    ("tserver-root-hard-limit", "hard_limit") => limit,
                    _ => panic!("unexpected gauge: {key} {native}"),
                }
            }
        };
        assert_eq!(original.node_at_hard_limit(gauges(Some(u64::MAX), Some(u64::MAX))), Some(NODE));
        assert_eq!(original.node_at_hard_limit(gauges(Some(0), Some(1))), None);
        assert_eq!(original.node_at_hard_limit(gauges(Some(1), Some(0))), None);
        assert_eq!(original.node_at_hard_limit(gauges(Some(1), None)), None);
        assert_eq!(original.node_at_hard_limit(gauges(None, Some(1))), None);
        let late = TrackedMemoryOriginal { captured_until: FROM, ..original };
        assert_eq!(late.node_at_hard_limit(gauges(Some(1), Some(1))), None);
    }
}
