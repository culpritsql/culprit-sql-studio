//! The closed MySQL and MariaDB catalog. The host supplies authenticated carrier types.
pub mod rows;
pub mod scan;
mod source;

use culprit_check_kit::incident_limit::{Extent, FailureWeight};
use culprit_check_kit::sections::failures::RecordedFailure;
use culprit_model::MeasurementScope;
use culprit_protocol::capture_history::RecordedRead;
use culprit_protocol::{DiagnosticEvidenceRef, StateSnapshotDescription, declared_reads::RowsOfReads};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    conflict_losers::ConflictLosers,
    galera::{ClusterHealth, MariadbGaleraMetadata},
    group_replication::{MysqlGroupMember, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint},
    jobs::{MysqlEventsMetadata, MysqlEventsSnapshot},
    member_history::{self, ReplicationMemberReading},
    member_log::GroupMemberLog,
    metadata_locks::MetadataLockContextDescription,
    native_failures::error_log::{MysqlErrorLogObservation, MysqlErrorLogSnapshot},
    reads::every_read,
    replica_writers::ReplicaWriters,
    request_work::MysqlCurrentRequestWorkObservation,
    session_memory::SessionMemorySnapshot,
    source_question::MysqlQuestion,
    thread_pool::sessions::{self, ThreadGroupSession},
};

macro_rules! declare_facts {
    (
        point { $($dataset:ident = $read:ty => $fact:ident($row:ty);)* }
        common { $($common:ident = $common_read:ty => $common_fact:ident($common_row:ty);)* }
        server { $($server:ident = $server_read:ty => $server_fact:ident($server_row:ty);)* }
        own { $($own:ident = $own_read:ty => $($own_fact:ident($own_row:ty)),*;)* }
        shared { $($shared:ident = $shared_read:ty => $($shared_fact:ident($shared_row:ty)),*;)* }
        paged { $($paged:ty;)* }
    ) => {
        /// Closed catalog of MySQL and MariaDB facts across live scans, captures, and warehouse storage.
        #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
        #[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
        #[derive(culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
        pub enum MysqlFact<Row, Read, Focus> {
            // Whole reads, which belong to a scan.
            ClusterHealth(ClusterHealth),
            SessionMemorySnapshot(Box<SessionMemorySnapshot>),
            GroupReplication(RecordedRead<Read>),
            Galera(RecordedRead<Read>),
            ScheduledEvents {
                snapshot: Box<MysqlEventsSnapshot<Row>>,
                read_complete: bool,
            },
            ErrorLog(Box<MysqlErrorLogSnapshot>),
            // What a capture says about its own question.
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
            // The rows of the table's reads.
            $($fact(Box<$row>),)*
            $($common_fact(Box<$common_row>),)*
            $($server_fact(Box<$server_row>),)*
            $($($own_fact(Box<$own_row>),)*)*
            $($($shared_fact(Box<$shared_row>),)*)*
        }
    };
}
every_read! { declare_facts }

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

    /// The source of such a row. A read with several sources says here which of its rows has which.
    fn sample_source(&self) -> Option<&'static str> {
        match self {
            Self::MysqlGroupReplication(point) => Some(point.source()),
            Self::ThreadGroupSession(_) => Some(sessions::SOURCE),
            _ => match self.read_sources()? {
                [source] => Some(source),
                _ => None,
            },
        }
    }

    /// The name of a row's source, and the one of the row in it.
    pub fn row_record(&self) -> culprit_model::Result<(&'static str, String)> {
        let source = self.sample_source().ok_or_else(crate::invalid)?;
        Ok((source, self.read_row().ok_or_else(crate::invalid)?.row_key()?))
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
    /// What a read was asked is no row, and neither are the whole reads of a scan, which say it in `singleton_envelope`.
    fn sample_scope(&self) -> MeasurementScope {
        self.read_row().map_or(MeasurementScope::Unknown, |row| row.scope())
    }

    fn valid_sample_from(&self, source: &str) -> bool {
        self.sample_source() == Some(source) && self.read_row().is_some_and(|row| row.is_valid_row())
    }

    fn matches_sample_key(&self, key: &str) -> bool {
        self.is_read_as(key)
    }

    fn is_named_by_its_read(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests;
