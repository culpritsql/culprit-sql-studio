//! YugabyteDB YSQL provider incident classification.
use super::*;

pub(super) const ENGINE: EngineId = crate::engine_ids::YUGABYTE;

pub(super) fn from_operational_record(
    family: ProviderIncidentSource,
    header: &CollectionDescription,
    row: &crate::Observation,
) -> Option<ProviderIncident> {
    if family != ProviderIncidentSource::YsqlOperational {
        return None;
    }
    match &row.body {
        _ if row.source == YSQL_ASH_SOURCE => Some(ProviderIncident::YsqlStorageWait {
            request: Box::new(YsqlStorageWaitEvidence::from_original(header, row)?.request),
        }),
        crate::ObservationBody::CounterSet(point)
            if row.source == YB_SERVERS_METRICS_SOURCE && point.key().ok()? == row.key =>
        {
            ProviderIncident::tracked_memory_limit(header, point)
        }
        crate::ObservationBody::Engine(crate::facts::EngineFact::Yugabyte(
            crate::facts::YugabyteFact::Termination(point),
        )) if row.source == YB_TERMINATED_QUERIES_SOURCE && point.key().ok()? == row.key => {
            ProviderIncident::termination(header, point)
        }
        _ => None,
    }
}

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
                        && v.native_object == YB_SERVERS_METRICS_SOURCE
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
    pub(super) fn termination(header: &CollectionDescription, point: &YsqlTerminationObservation) -> Option<Self> {
        if !point.fits_capture(
            &header.target,
            &header.partition,
            &header.source,
            header.observation.snapshot().map(|snapshot| snapshot.observed_until.as_str()),
        ) || point.emitter_node.as_deref() != Some(point.node.as_str())
        {
            return None;
        }
        Some(Self::YsqlTermination { node: point.node.clone(), reason: point.reason, ended_at: point.ended_at.clone() })
    }
}
