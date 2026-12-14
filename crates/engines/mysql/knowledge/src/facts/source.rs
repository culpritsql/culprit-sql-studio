//! The same native membership rules apply to the live selection and its reopened rows.
use super::MysqlFact;
use crate::{
    capture_dataset::MysqlCaptureDataset, replication_trends::ReplicationCaptureScope, resource_discovery::InstanceRead,
};
use culprit_protocol::{
    DatasetFields, NativeReadContext, StateSnapshotDescription, TelemetryCollection,
    source_observation::CollectionSource,
};

type Snapshot<D> = StateSnapshotDescription<DatasetFields<D>>;

impl<Row, Read, Focus> MysqlFact<Row, Read, Focus> {
    pub fn snapshot_collection<D: From<MysqlCaptureDataset> + Copy>(
        &self,
        snapshot: &Snapshot<D>,
    ) -> TelemetryCollection<DatasetFields<D>> {
        TelemetryCollection::Snapshot(match self {
            Self::MysqlEventsScope { .. } => DatasetFields::Jobs,
            Self::GroupReplicationScope { .. } => InstanceRead::GroupReplication.dataset(),
            Self::GaleraScope { .. } => InstanceRead::Galera.dataset(),
            _ => snapshot.dataset,
        })
    }

    pub fn scope_database_writable(&self) -> Option<bool> {
        match self {
            Self::MysqlEventsScope { metadata } => Some(metadata.database_writable),
            _ => None,
        }
    }

    pub fn snapshot_scope_covers_request<D: From<MysqlCaptureDataset> + PartialEq>(
        &self,
        snapshot: &Snapshot<D>,
    ) -> bool {
        match self {
            Self::MysqlEventsScope { metadata } => metadata.matches_snapshot(snapshot),
            _ => self.replication_scope(snapshot).is_some_and(|scope| scope.covers_snapshot(snapshot)),
        }
    }

    pub fn matches_selection_scope<D: From<MysqlCaptureDataset> + PartialEq>(
        &self,
        source: &impl CollectionSource,
        snapshot: &Snapshot<D>,
    ) -> bool {
        match self {
            Self::MysqlEventsScope { metadata } => metadata.source_context(source, snapshot).is_some(),
            _ => self.replication_capture(source, snapshot).is_some(),
        }
    }

    fn replication_scope<'a, D>(&'a self, snapshot: &'a Snapshot<D>) -> Option<ReplicationCaptureScope<'a>> {
        Some(match self {
            Self::GroupReplicationScope { metadata } => ReplicationCaptureScope::Group(metadata, &snapshot.sources),
            Self::GaleraScope { metadata } => ReplicationCaptureScope::Galera(metadata, snapshot.sources.first()?),
            _ => return None,
        })
    }

    pub fn replication_capture<'a, D: From<MysqlCaptureDataset> + PartialEq>(
        &'a self,
        source: &impl CollectionSource,
        snapshot: &'a Snapshot<D>,
    ) -> Option<(ReplicationCaptureScope<'a>, NativeReadContext)> {
        let scope = self.replication_scope(snapshot)?;
        let (target, partition) = source.target_partition();
        let context = scope.bind(target, partition, source.source_name(), source.continuity(), snapshot)?;
        Some((scope, context))
    }

    /// A named native scope must refuse a different row, even when both scans had the same population.
    pub fn accepts_scoped_sample<D: From<MysqlCaptureDataset> + PartialEq>(
        &self,
        source: &impl CollectionSource,
        snapshot: &Snapshot<D>,
        row: Option<&Self>,
    ) -> Option<bool> {
        match self {
            Self::MysqlEventsScope { metadata } => {
                let Some(Self::MysqlScheduledEvent(event)) = row else { return Some(false) };
                Some(
                    metadata
                        .source_context(source, snapshot)
                        .is_some_and(|context| metadata.admits_event(&context, event)),
                )
            }
            Self::GroupReplicationScope { .. } | Self::GaleraScope { .. } => {
                Some(self.replication_capture(source, snapshot).is_some_and(|(scope, context)| match row {
                    Some(Self::MysqlGroupReplication(point)) => scope.accepts_group_point(&context, point),
                    Some(Self::MariadbGalera(point)) => scope.accepts_galera_point(&context, point),
                    _ => false,
                }))
            }
            _ => None,
        }
    }

    pub fn permits_unscoped_sample(&self) -> bool {
        matches!(self, Self::MysqlErrorLog(_) | Self::SessionMemory(_))
    }
}
