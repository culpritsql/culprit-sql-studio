//! The closed MySQL and MariaDB catalog. The host supplies authenticated carrier types.
use culprit_model::{MeasurementScope, plan::DefinitionPayload};
use culprit_protocol::capture_history::RecordedRead;
use culprit_protocol::{NativeReadContext, StateSnapshotDescription};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    galera::{ClusterHealth, MariadbGaleraMetadata, MariadbGaleraPoint},
    group_replication::{MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint},
    jobs::{MysqlEventsMetadata, MysqlEventsSnapshot, MysqlScheduledEvent, ScheduledEventRecord},
    metadata_locks::MetadataLockContextDescription,
    native_failures::error_log::{MysqlErrorLogObservation, MysqlErrorLogSnapshot},
    request_work::MysqlCurrentRequestWorkObservation,
    session_memory::{SessionMemoryObservation, SessionMemorySnapshot},
};

/// Closed catalog of MySQL and MariaDB facts across live scans, captures, and warehouse storage.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum MysqlFact<Row, Read, Focus> {
    ClusterHealth(ClusterHealth),
    SessionMemorySnapshot(Box<SessionMemorySnapshot>),
    GroupReplication(RecordedRead<Read>),
    Galera(RecordedRead<Read>),
    ScheduledEvents { snapshot: Box<MysqlEventsSnapshot<Row>>, read_complete: bool },
    ErrorLog(Box<MysqlErrorLogSnapshot>),
    MysqlErrorLog(Box<MysqlErrorLogObservation>),
    MysqlScheduledEvent(Box<MysqlScheduledEvent>),
    MysqlGroupReplication(Box<MysqlGroupReplicationPoint>),
    MariadbGalera(Box<MariadbGaleraPoint>),
    SessionMemory(Box<SessionMemoryObservation>),
    CurrentRequestWork(Box<MysqlCurrentRequestWorkObservation>),
    MysqlEventsScope { metadata: Box<MysqlEventsMetadata> },
    GroupReplicationScope { metadata: Box<MysqlGroupReplicationMetadata> },
    GaleraScope { metadata: Box<MariadbGaleraMetadata> },
    MetadataLockContextScope(Box<MetadataLockContextDescription<Focus>>),
}

#[derive(Serialize)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum PublishedSnapshot<'a, D> {
    MysqlEvents {
        snapshot: &'a StateSnapshotDescription<D>,
        metadata: &'a MysqlEventsMetadata,
    },
    GroupReplicationContext {
        snapshot: &'a StateSnapshotDescription<D>,
        plugin_status: Option<&'a str>,
        members_layout: bool,
        statistics_layout: bool,
    },
    GaleraContext {
        snapshot: &'a StateSnapshotDescription<D>,
        metadata: &'a MariadbGaleraMetadata,
    },
}

impl<Row, Read, Focus> MysqlFact<Row, Read, Focus> {
    /// Public coverage deliberately omits the native database, group identity and private replica topology.
    pub fn published_snapshot<'a, D: Serialize>(
        &'a self,
        snapshot: &'a StateSnapshotDescription<D>,
    ) -> Option<impl Serialize + 'a> {
        Some(match self {
            Self::MysqlEventsScope { metadata } => PublishedSnapshot::MysqlEvents { snapshot, metadata },
            Self::GroupReplicationScope { metadata } => PublishedSnapshot::GroupReplicationContext {
                snapshot,
                plugin_status: metadata.plugin_status.as_deref(),
                members_layout: metadata.members_layout,
                statistics_layout: metadata.statistics_layout,
            },
            Self::GaleraScope { metadata } => PublishedSnapshot::GaleraContext { snapshot, metadata },
            _ => return None,
        })
    }

    pub fn bind_jobs(&self, rows: culprit_protocol::scheduler::SchedulerRows<Row>, read_complete: bool) -> Option<Self>
    where
        Row: ScheduledEventRecord,
    {
        let Self::MysqlEventsScope { metadata } = self else {
            return None;
        };
        let snapshot = rows.with_metadata(metadata.as_ref().clone(), read_complete)?;
        Some(Self::ScheduledEvents { snapshot, read_complete })
    }

    pub fn is_jobs_scope(&self) -> bool {
        matches!(self, Self::MysqlEventsScope { .. })
    }

    pub fn as_cluster_health(&self) -> Option<&ClusterHealth> {
        match self {
            Self::ClusterHealth(c) => Some(c),
            _ => None,
        }
    }

    pub fn is_valid_sample(&self) -> bool {
        match self {
            Self::MysqlErrorLog(obs) => obs.is_valid(),
            Self::MysqlScheduledEvent(point) => point.is_valid(),
            Self::MysqlGroupReplication(point) => point.is_valid(),
            Self::MariadbGalera(point) => point.is_valid(),
            Self::SessionMemory(obs) => obs.is_valid(),
            Self::CurrentRequestWork(point) => point.is_valid(),
            _ => false,
        }
    }

    /// Only the registered instance sources produce these live samples. A retained
    /// error log can also be qualified by its enclosing import, outside this path.
    pub fn instance_record(&self) -> culprit_model::Result<(&'static str, String)> {
        let source = match self {
            Self::MysqlErrorLog(_) => crate::reads::sources::NATIVE_FAILURES.name,
            Self::SessionMemory(_) => crate::reads::sources::SESSION_MEMORY.name,
            Self::MysqlGroupReplication(point) => point.source(),
            Self::MariadbGalera(point) => point.source(),
            _ => return Err(crate::invalid()),
        };
        Ok((source, self.sample_key()?))
    }

    fn sample_key(&self) -> culprit_model::Result<String> {
        match self {
            Self::MysqlErrorLog(obs) => obs.key(),
            Self::MysqlScheduledEvent(point) => point.key(),
            Self::MysqlGroupReplication(point) => point.key(),
            Self::MariadbGalera(point) => point.key(),
            Self::SessionMemory(obs) => obs.key(),
            Self::CurrentRequestWork(point) => point.key(),
            _ => Err(crate::invalid()),
        }
    }

    pub fn matches_sample_key(&self, key: &str) -> bool {
        self.sample_key().is_ok_and(|expected| expected == key)
    }

    pub fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::MysqlErrorLog(_) => true,
            Self::MysqlScheduledEvent(_) => source == crate::jobs::SOURCE,
            Self::MysqlGroupReplication(point) => source == point.source(),
            Self::MariadbGalera(point) => source == point.source(),
            Self::SessionMemory(obs) => obs.source == source,
            Self::CurrentRequestWork(point) => point.is_valid(),
            _ => false,
        }
    }

    pub fn redact_sample(&mut self) {
        match self {
            Self::MysqlErrorLog(obs) => obs.redact(),
            Self::CurrentRequestWork(obs) => obs.redact(culprit_mysql_portable::PROFILE.grammar()),
            _ => {}
        }
    }

    pub fn default_sample_scope(&self) -> MeasurementScope {
        match self {
            Self::MysqlErrorLog(_)
            | Self::MysqlGroupReplication(_)
            | Self::MariadbGalera(_)
            | Self::SessionMemory(_) => MeasurementScope::Server,
            _ => MeasurementScope::Database,
        }
    }

    pub fn jobs_context(&self) -> Option<&NativeReadContext> {
        match self {
            Self::ScheduledEvents { snapshot, .. } => Some(&snapshot.context),
            _ => None,
        }
    }

    pub fn is_operational_health(&self) -> bool {
        matches!(self, Self::ClusterHealth(_))
    }

    pub fn is_jobs_fact(&self) -> bool {
        matches!(self, Self::ScheduledEvents { .. })
    }

    pub fn native_failure_buffer(&self) -> Option<&dyn culprit_check_kit::sections::failures::NativeFailureBuffer> {
        let Self::ErrorLog(buffer) = self else { return None };
        Some(buffer.as_ref())
    }

    pub fn singleton_envelope(&self) -> Option<(&str, MeasurementScope)> {
        match self {
            Self::ClusterHealth(_) => Some((crate::reads::sources::CLUSTER_HEALTH.name, MeasurementScope::Server)),
            Self::SessionMemorySnapshot(_) => {
                Some((crate::reads::sources::SESSION_MEMORY.name, MeasurementScope::Server))
            }
            Self::ScheduledEvents { .. } => Some((crate::jobs::SOURCE, MeasurementScope::Database)),
            Self::ErrorLog(v) => Some((v.source.as_str(), MeasurementScope::Server)),
            _ => None,
        }
    }

    pub fn record_definitions<'a>(&'a self, fields: &mut culprit_protocol::DefinitionFields<'a, '_>) {
        if let Some(statement) = self.current_request_statement() {
            fields.add(culprit_protocol::DefinitionContentKind::Sql, "statement", statement);
        }
    }

    pub fn current_request_statement(&self) -> Option<&DefinitionPayload> {
        if let Self::CurrentRequestWork(point) = self { Some(&point.statement) } else { None }
    }

    pub fn metadata_lock_context(&self) -> Option<&MetadataLockContextDescription<Focus>> {
        match self {
            Self::MetadataLockContextScope(description) => Some(description),
            _ => None,
        }
    }

    pub fn statement_event_work(&self) -> Option<&MysqlCurrentRequestWorkObservation> {
        match self {
            Self::CurrentRequestWork(row) => Some(row),
            _ => None,
        }
    }
}

impl<Row: ScheduledEventRecord, Read, Focus> MysqlFact<Row, Read, Focus> {
    pub fn is_valid_jobs_read(&self) -> bool {
        match self {
            Self::ScheduledEvents { snapshot, read_complete } => snapshot.is_valid_read(*read_complete),
            _ => false,
        }
    }
}
