//! MySQL and MariaDB native facts (`MysqlFact`).

use crate::facts::singleton::snapshot_field;
use crate::telemetry::NativeDataset;
use culprit_mysql_knowledge::{
    capture_dataset::MysqlCaptureDataset as MysqlDataset,
    group_replication::MYSQL_GROUP_REPLICATION_SOURCE,
    native_failures::error_log::{MysqlErrorLogObservation, MysqlErrorLogSnapshot},
    session_memory::SessionMemorySnapshot,
    source_question::MysqlQuestion,
};

use culprit_protocol::{ActivitySnapshotDescription, NativeReadContext};

use crate::facts::{
    EngineFact,
    recorded::{RecordedReads, recorded_reads},
};
use crate::telemetry::*;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot, source_id};
use culprit_model::error::Result;
use culprit_mysql_knowledge::galera::ClusterHealth;

/// Bind the owner's native catalog to the host's record, receipt and selected request carriers.
pub type MysqlFact =
    culprit_mysql_knowledge::facts::MysqlFact<Observation, CapturedOperationalRead, ActivityBlockingFocusResult>;

/// Operations that bind the MySQL catalog to the host's authenticated capture and report unions.
pub(super) trait MysqlRecords: Sized {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion>;
    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection;
    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus>;
    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool;
    fn scope_database_writable(&self) -> Option<bool>;
    fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool;
    fn matches_selection_scope(&self, source: &CollectionDescription, snapshot: &StateSnapshotDescription) -> bool;
    fn accepts_scoped_operational_row(
        &self,
        source: &CollectionDescription,
        _snapshot: &StateSnapshotDescription,
        row: &Observation,
    ) -> Result<Option<bool>>;
    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool;
    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)>;
}

impl MysqlRecords for MysqlFact {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        match self {
            Self::MetadataLockContextScope(_) => Some(SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext)),
            _ => None,
        }
    }

    fn snapshot_collection(&self, snapshot: &StateSnapshotDescription) -> TelemetryCollection {
        let dataset = match self {
            Self::MysqlEventsScope { .. } => SnapshotDataset::Jobs,
            Self::GroupReplicationScope { .. } => {
                SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::GroupReplication))
            }
            Self::GaleraScope { .. } => SnapshotDataset::Native(NativeDataset::Mysql(MysqlDataset::Galera)),
            _ => snapshot.dataset,
        };
        TelemetryCollection::Snapshot(dataset)
    }

    fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus> {
        self.metadata_lock_context().map(|context| &context.request.focus)
    }

    fn snapshot_scope_covers_request(&self, snapshot: &StateSnapshotDescription) -> bool {
        match self {
            Self::MysqlEventsScope { metadata } => event_metadata_matches_snapshot(metadata, snapshot),
            Self::GroupReplicationScope { metadata } => {
                group_replication_header_is_valid(snapshot) && metadata.is_valid()
            }
            Self::GaleraScope { metadata } => galera_header_is_valid(snapshot) && metadata.is_valid(),
            _ => false,
        }
    }

    fn scope_database_writable(&self) -> Option<bool> {
        match self {
            Self::MysqlEventsScope { metadata } => Some(metadata.database_writable),
            _ => None,
        }
    }

    fn scope_partition_is_consistent(
        &self,
        source: &CollectionDescription,
        snapshot: &StateSnapshotDescription,
    ) -> bool {
        match self {
            Self::MysqlEventsScope { metadata } => event_metadata_matches_source(metadata, source, snapshot),
            Self::GroupReplicationScope { .. } => {
                group_replication_context(source).is_ok() && source.is_partition_qualified()
            }
            Self::GaleraScope { .. } => galera_context(source).is_ok() && source.is_partition_qualified(),
            _ => false,
        }
    }

    fn matches_selection_scope(&self, source: &CollectionDescription, snapshot: &StateSnapshotDescription) -> bool {
        match self {
            Self::MysqlEventsScope { metadata } => {
                snapshot.dataset == SnapshotDataset::Jobs && event_metadata_matches_source(metadata, source, snapshot)
            }
            Self::GroupReplicationScope { .. } | Self::GaleraScope { .. } => source.observation.covers_request(),
            _ => false,
        }
    }

    fn accepts_scoped_operational_row(
        &self,
        source: &CollectionDescription,
        _snapshot: &StateSnapshotDescription,
        row: &Observation,
    ) -> Result<Option<bool>> {
        match self {
            Self::MysqlEventsScope { .. } => match &row.body {
                ObservationBody::Engine(EngineFact::Mysql(Self::MysqlScheduledEvent(event))) => {
                    Ok(Some(event_fits_source(event, source)))
                }
                _ => Ok(Some(false)),
            },
            Self::GroupReplicationScope { .. } => match &row.body {
                ObservationBody::Engine(EngineFact::Mysql(Self::MysqlGroupReplication(point))) => {
                    Ok(Some(group_point_fits_source(point, source)))
                }
                _ => Ok(Some(false)),
            },
            Self::GaleraScope { .. } => match &row.body {
                ObservationBody::Engine(EngineFact::Mysql(Self::MariadbGalera(point))) => {
                    Ok(Some(galera_point_fits_source(point, source)))
                }
                _ => Ok(Some(false)),
            },
            _ => Ok(None),
        }
    }

    fn fits_unscoped_operational_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::CurrentRequestWork(_) => false,
            Self::MysqlScheduledEvent(event) => event_fits_source(event, source),
            Self::MysqlGroupReplication(point) => group_point_fits_source(point, source),
            Self::MariadbGalera(point) => galera_point_fits_source(point, source),
            _ => true,
        }
    }

    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)> {
        match self {
            Self::ScheduledEvents { snapshot, read_complete } => Some((snapshot.as_ref(), *read_complete)),
            _ => None,
        }
    }
}

snapshot_field!(Mysql, MysqlFact::ClusterHealth(ClusterHealth) => cluster_health,
    edit cluster_health_mut,
    set set_cluster_health(ClusterHealth)
);

pub const GROUP_REPLICATION: RecordedReads =
    recorded_reads!(Mysql, MysqlFact::GroupReplication, MYSQL_GROUP_REPLICATION_SOURCE, Server);

pub const GALERA: RecordedReads = recorded_reads!(Mysql, MysqlFact::Galera, source_id::CLUSTER_HEALTH, Server);

pub fn scheduled_events(snapshot: &Snapshot) -> Option<(&MysqlEventsSnapshot, bool)> {
    match snapshot.jobs_fact().ok()?? {
        EngineFact::Mysql(MysqlFact::ScheduledEvents { snapshot, read_complete }) => {
            Some((snapshot.as_ref(), *read_complete))
        }
        _ => None,
    }
}

snapshot_field!(Mysql, MysqlFact::ErrorLog(MysqlErrorLogSnapshot) => error_log,
    via EngineFact::is_native_failures_fact,
    set set_error_log(MysqlErrorLogSnapshot)
);

snapshot_field!(Mysql, MysqlFact::SessionMemorySnapshot(SessionMemorySnapshot) => session_memory,
    set set_session_memory(SessionMemorySnapshot)
);

pub fn metadata_lock_context_observation(
    snapshot: ActivitySnapshotDescription,
    focus_key: String,
    execution: impl Into<Box<NativeReadContext>>,
    result: impl Into<Box<MetadataLockContextDescription>>,
) -> SourceObservation {
    SourceObservation::activity_source_read(
        snapshot,
        focus_key,
        execution,
        MysqlFact::MetadataLockContextScope(result.into()),
    )
}

impl crate::facts::EngineFact {
    pub fn metadata_lock_context(&self) -> Option<&crate::telemetry::MetadataLockContextDescription> {
        let Self::Mysql(fact) = self else { return None };
        fact.metadata_lock_context()
    }
}

impl EngineFact {
    pub(super) fn mysql_failure_point(&self) -> Option<&MysqlErrorLogObservation> {
        let Self::Mysql(MysqlFact::MysqlErrorLog(row)) = self else { return None };
        Some(row.as_ref())
    }
}

impl From<MysqlErrorLogSnapshot> for EngineFact {
    fn from(snapshot: MysqlErrorLogSnapshot) -> Self {
        MysqlFact::ErrorLog(Box::new(snapshot)).into()
    }
}
