//! The closed MySQL and MariaDB catalog. The host supplies authenticated carrier types.
pub mod rows;
pub mod scan;
mod source;

use culprit_check_kit::incident_limit::{Extent, FailureWeight};
use culprit_check_kit::sections::failures::RecordedFailure;
use culprit_model::MeasurementScope;
use culprit_protocol::capture_history::RecordedRead;
use culprit_protocol::{DiagnosticEvidenceRef, StateSnapshotDescription};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    conflict_losers::{CONFLICT_LOSERS_SOURCE, ConflictLosers},
    galera::{ClusterHealth, MariadbGaleraMetadata, MariadbGaleraPoint},
    group_replication::{MysqlGroupMember, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint},
    jobs::{MysqlEventsMetadata, MysqlEventsSnapshot, MysqlScheduledEvent},
    member_history::{self, ReplicationMemberReading},
    member_log::{GroupMemberLog, MEMBER_LOG_SOURCE},
    metadata_locks::MetadataLockContextDescription,
    native_failures::error_log::{MysqlErrorLogObservation, MysqlErrorLogSnapshot},
    replica_writers::{REPLICA_WRITERS_SOURCE, ReplicaWriters},
    request_work::MysqlCurrentRequestWorkObservation,
    session_memory::{SessionMemoryObservation, SessionMemorySnapshot},
    source_question::MysqlQuestion,
    thread_pool::sessions::{self, ThreadGroupSession},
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
    ScheduledEvents {
        snapshot: Box<MysqlEventsSnapshot<Row>>,
        read_complete: bool,
    },
    ErrorLog(Box<MysqlErrorLogSnapshot>),
    MysqlErrorLog(Box<MysqlErrorLogObservation>),
    MysqlScheduledEvent(Box<MysqlScheduledEvent>),
    MysqlGroupReplication(Box<MysqlGroupReplicationPoint>),
    MariadbGalera(Box<MariadbGaleraPoint>),
    SessionMemory(Box<SessionMemoryObservation>),
    CurrentRequestWork(Box<MysqlCurrentRequestWorkObservation>),
    MysqlEventsScope {
        metadata: Box<MysqlEventsMetadata>,
    },
    GroupReplicationScope {
        metadata: Box<MysqlGroupReplicationMetadata>,
    },
    GaleraScope {
        metadata: Box<MariadbGaleraMetadata>,
    },
    MetadataLockContextScope(Box<MetadataLockContextDescription<Focus>>),
    /// What a read was asked, if the question alone says it.
    SourceQuestion(MysqlQuestion),
    GroupMemberLog(Box<GroupMemberLog>),
    ReplicaWriters(Box<ReplicaWriters>),
    ConflictLosers(Box<ConflictLosers>),
    ThreadGroupSession(Box<ThreadGroupSession>),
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

impl<Row, Read, Focus> From<ClusterHealth> for MysqlFact<Row, Read, Focus> {
    fn from(health: ClusterHealth) -> Self {
        Self::ClusterHealth(health)
    }
}

impl<Row, Read, Focus> MysqlFact<Row, Read, Focus> {
    pub fn failure_weight(&self) -> Option<FailureWeight> {
        let Self::MysqlErrorLog(row) = self else { return None };
        row.incident_weight()
    }

    /// The server's own log names no statement and no client. A statement that didn't get a lock isn't in there at all: only
    /// its session is told about errors 1205 and 1213.
    pub fn recorded_failure(&self) -> Option<RecordedFailure<'_>> {
        let Self::MysqlErrorLog(row) = self else { return None };
        let at = Some(row.logged_at.as_str());
        Some(RecordedFailure { position: row.position, at, ..RecordedFailure::default() })
    }

    /// What this row adds to the trouble that it shows.
    pub fn incident_extent(&self) -> Extent {
        if matches!(self, Self::MysqlErrorLog(_)) { Extent::times(1) } else { Extent::default() }
    }

    /// Public coverage deliberately omits the native database, group identity and private replica topology.
    pub(crate) fn published_snapshot<'a, D: Serialize>(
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
        Row: rows::OwnRow,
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

    /// Only the registered instance sources produce these live samples. A retained
    /// error log can also be qualified by its enclosing import, outside this path.
    pub fn instance_record(&self) -> culprit_model::Result<(&'static str, String)> {
        let source = match self {
            Self::MysqlErrorLog(_) => crate::reads::sources::NATIVE_FAILURES.name,
            Self::SessionMemory(_) => crate::reads::sources::SESSION_MEMORY.name,
            Self::MysqlGroupReplication(point) => point.source(),
            Self::MariadbGalera(point) => point.source(),
            Self::GroupMemberLog(_) => MEMBER_LOG_SOURCE,
            Self::ReplicaWriters(_) => REPLICA_WRITERS_SOURCE,
            Self::ConflictLosers(_) => CONFLICT_LOSERS_SOURCE,
            Self::ThreadGroupSession(_) => sessions::SOURCE,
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
            Self::GroupMemberLog(log) => log.key(),
            Self::ReplicaWriters(found) => found.key(),
            Self::ConflictLosers(found) => found.key(),
            Self::ThreadGroupSession(session) => Ok(session.key().into()),
            _ => Err(crate::invalid()),
        }
    }

    pub fn redact_sample(&mut self) {
        match self {
            Self::MysqlErrorLog(obs) => obs.redact(),
            Self::CurrentRequestWork(obs) => obs.redact(culprit_mysql_portable::PROFILE.grammar()),
            Self::ThreadGroupSession(session) => {
                session.statement.redact_for_grammar(culprit_mysql_portable::PROFILE.grammar());
            }
            // Names, addresses of servers, IDs, states, clocks and counts.
            Self::MysqlScheduledEvent(_)
            | Self::MysqlGroupReplication(_)
            | Self::GroupMemberLog(_)
            | Self::ReplicaWriters(_)
            | Self::ConflictLosers(_)
            | Self::MariadbGalera(_)
            | Self::SessionMemory(_) => {}
            // What a read was asked. The request in it comes from a row that is already in the archive.
            Self::MysqlEventsScope { .. }
            | Self::GroupReplicationScope { .. }
            | Self::GaleraScope { .. }
            | Self::MetadataLockContextScope(_)
            | Self::SourceQuestion(_) => {}
            // Whole reads belong to a scan. The archive takes their rows one by one.
            Self::ClusterHealth(_)
            | Self::SessionMemorySnapshot(_)
            | Self::GroupReplication(_)
            | Self::Galera(_)
            | Self::ScheduledEvents { .. }
            | Self::ErrorLog(_) => {}
        }
    }

    pub fn native_failure_buffer(
        &self,
    ) -> Option<culprit_check_kit::sections::failures::FailureView<'_, MysqlErrorLogObservation>> {
        let Self::ErrorLog(buffer) = self else { return None };
        Some(crate::native_failures::view(buffer))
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
        if let Some(point) = self.current_request_work() {
            fields.add(culprit_protocol::DefinitionContentKind::Sql, "statement", &point.statement);
        }
        if let Some(session) = self.thread_group_session() {
            fields.add(culprit_protocol::DefinitionContentKind::Sql, "statement", &session.statement);
        }
    }

    pub fn cluster_health(&self) -> Option<&ClusterHealth> {
        match self {
            Self::ClusterHealth(health) => Some(health),
            _ => None,
        }
    }

    pub fn metadata_lock_context(&self) -> Option<&MetadataLockContextDescription<Focus>> {
        match self {
            Self::MetadataLockContextScope(description) => Some(description),
            _ => None,
        }
    }

    pub fn member_log(&self) -> Option<&GroupMemberLog> {
        if let Self::GroupMemberLog(log) = self { Some(log) } else { None }
    }

    pub fn replica_writers(&self) -> Option<&ReplicaWriters> {
        if let Self::ReplicaWriters(found) = self { Some(found) } else { None }
    }

    pub fn conflict_losers(&self) -> Option<&ConflictLosers> {
        if let Self::ConflictLosers(found) = self { Some(found) } else { None }
    }

    /// What a member of a group or a cluster counted, if this row has it.
    pub fn member_reading(&self, reference: &DiagnosticEvidenceRef) -> Option<ReplicationMemberReading> {
        match self {
            Self::MysqlGroupReplication(point) => match point.as_ref() {
                MysqlGroupReplicationPoint::Statistics(counted) => member_history::group_reading(counted, reference),
                MysqlGroupReplicationPoint::Member(_) => None,
            },
            Self::MariadbGalera(point) => member_history::galera_reading(point, reference),
            _ => None,
        }
    }

    pub fn thread_group_session(&self) -> Option<&ThreadGroupSession> {
        if let Self::ThreadGroupSession(session) = self { Some(session) } else { None }
    }

    /// One row of a group's list.
    pub fn group_member(&self) -> Option<&MysqlGroupMember> {
        let Self::MysqlGroupReplication(point) = self else { return None };
        if let MysqlGroupReplicationPoint::Member(member) = point.as_ref() { Some(member) } else { None }
    }

    pub fn current_request_work(&self) -> Option<&MysqlCurrentRequestWorkObservation> {
        match self {
            Self::CurrentRequestWork(row) => Some(row),
            _ => None,
        }
    }
}

impl<Row, Read, Focus> culprit_protocol::SamplePayload for MysqlFact<Row, Read, Focus> {
    fn sample_scope(&self) -> MeasurementScope {
        match self {
            Self::MysqlErrorLog(_)
            | Self::MysqlGroupReplication(_)
            | Self::MariadbGalera(_)
            | Self::GroupMemberLog(_)
            | Self::ReplicaWriters(_)
            | Self::ConflictLosers(_)
            | Self::ThreadGroupSession(_)
            | Self::SessionMemory(_) => MeasurementScope::Server,
            Self::MysqlScheduledEvent(_) | Self::CurrentRequestWork(_) => MeasurementScope::Database,
            // No rows: what a read was asked, and the whole reads of a scan, which say it in `singleton_envelope`.
            Self::MysqlEventsScope { .. }
            | Self::GroupReplicationScope { .. }
            | Self::GaleraScope { .. }
            | Self::MetadataLockContextScope(_)
            | Self::SourceQuestion(_)
            | Self::ClusterHealth(_)
            | Self::SessionMemorySnapshot(_)
            | Self::GroupReplication(_)
            | Self::Galera(_)
            | Self::ScheduledEvents { .. }
            | Self::ErrorLog(_) => MeasurementScope::Unknown,
        }
    }

    fn valid_sample_from(&self, source: &str) -> bool {
        match self {
            Self::MysqlErrorLog(obs) => source == crate::reads::sources::NATIVE_FAILURES.name && obs.is_valid(),
            Self::MysqlScheduledEvent(point) => source == crate::jobs::SOURCE && point.is_valid(),
            Self::MysqlGroupReplication(point) => source == point.source() && point.is_valid(),
            Self::MariadbGalera(point) => source == point.source() && point.is_valid(),
            Self::SessionMemory(obs) => obs.source == source && obs.is_valid(),
            Self::CurrentRequestWork(point) => {
                source == crate::reads::sources::CURRENT_REQUEST_WORK.name && point.is_valid()
            }
            Self::GroupMemberLog(log) => source == MEMBER_LOG_SOURCE && log.is_valid(),
            Self::ReplicaWriters(found) => source == REPLICA_WRITERS_SOURCE && found.is_valid(),
            Self::ConflictLosers(found) => source == CONFLICT_LOSERS_SOURCE && found.is_valid(),
            Self::ThreadGroupSession(session) => source == sessions::SOURCE && session.is_valid(),
            _ => false,
        }
    }

    fn matches_sample_key(&self, key: &str) -> bool {
        self.sample_key().is_ok_and(|expected| expected == key)
    }

    fn is_named_by_its_read(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests;
