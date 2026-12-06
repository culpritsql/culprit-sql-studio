//! Positive request-level evidence from YugabyteDB's local active-session-history samples.
use super::ysql_operational_node;
use crate::MeasurementScope;
use crate::telemetry::{CollectionDescription, SnapshotDataset};
use culprit_model::ObservationBounds;
use culprit_protocol::{SourcePartition, TelemetryStream};

pub use culprit_yugabyte_knowledge::storage_wait::{
    YSQL_ASH_SOURCE, YsqlStorageOperation, YsqlStorageRequest, YsqlStorageWaitEvidence,
};

pub trait StorageWaitObservation: Sized {
    fn observation(&self, from: &str, until: &str) -> Option<crate::Observation>;
    fn from_original(header: &CollectionDescription, row: &crate::Observation) -> Option<Self>;
}
impl StorageWaitObservation for YsqlStorageWaitEvidence {
    fn observation(&self, from: &str, until: &str) -> Option<crate::Observation> {
        let counters = self.counters(from, until)?;
        Some(crate::Observation::sample(
            YSQL_ASH_SOURCE,
            counters.key().ok()?,
            crate::ObservationBody::CounterSet(Box::new(counters)),
        ))
    }
    fn from_original(header: &CollectionDescription, row: &crate::Observation) -> Option<Self> {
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
}
