use super::*;
impl ProviderIncident {
    pub(super) fn tracked_memory_limit(header: &CollectionDescription, point: &NativeCounterSet) -> Option<Self> {
        // yb_servers_metrics() can return a peer TServer over the same held YSQL connection.
        let node = point.identity.id.as_str();
        crate::engines::ysql_node_member(node)?;
        let snapshot = header.observation.snapshot()?;
        let bounds = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)?;
        let from = point.properties.get("observed-from")?;
        let until = point.properties.get("observed-until")?;
        ObservationBounds::new(from, until)?;
        if point.scope != MeasurementScope::Node
            || point.identity != NativeIdentity::new(node).qualified("node", node)
            || point.properties.get("available")? != "true"
            || point.properties.get("shared-host")? != "true"
            || !bounds.contains(from)
            || !bounds.contains(until)
            || point.properties.contains_key("tserver-root-hard-limit")
        {
            return None;
        }
        let gauge = |key, name| {
            point
                .counters
                .iter()
                .find(|v| {
                    v.key == key
                        && v.native_name == name
                        && v.native_object == "yb_servers_metrics"
                        && v.nature == CounterNature::Gauge
                        && v.unit == CounterUnit::Bytes
                        && v.scope == MeasurementScope::Node
                })?
                .value
                .integer()
        };
        let used = gauge("tserver-root-tracked-bytes", "tracked")?;
        let limit = gauge("tserver-root-hard-limit", "hard_limit")?;
        (limit > 0 && used >= limit).then(|| Self::TserverMemoryLimit { node: node.into() })
    }
    pub(super) fn termination(header: &CollectionDescription, point: &NativeCounterSet) -> Option<Self> {
        let node = header.source.strip_prefix("ysql-operational-")?;
        let fields = &point.properties;
        if point.scope != MeasurementScope::Node
            || fields.get("observation-kind")? != "retained-record"
            || point.identity.qualifiers.get("node")? != node
            || positive(point.identity.qualifiers.get("database_oid")?).is_none()
        {
            return None;
        }
        // The provider stores the execution identity as this native tuple, including the emitting node.
        type Execution = (Option<String>, Option<String>, Option<String>, String, TerminationReason);
        let (query, emitter, start, ended_at, reason): Execution = serde_json::from_str(&point.identity.id).ok()?;
        let reason_value = serde_json::to_value(reason).ok()?;
        if emitter.as_deref() != Some(node)
            || fields.get("ended-at")? != &ended_at
            || fields.get("query-id") != query.as_ref()
            || fields.get("started-at") != start.as_ref()
            || fields.get("reason")? != reason_value.as_str()?
            || start.as_deref().is_some_and(|at| ObservationBounds::new(at, &ended_at).is_none())
            || ObservationBounds::new(&ended_at, &header.observation.snapshot()?.observed_until).is_none()
        {
            return None;
        }
        Some(Self::YsqlTermination { node: node.into(), reason, ended_at })
    }
}
