//! MySQL and MariaDB native facts (`MysqlFact`).

use crate::facts::singleton::snapshot_field;
use culprit_mysql_knowledge::{
    group_replication::MYSQL_GROUP_REPLICATION_SOURCE, native_failures::error_log::MysqlErrorLogSnapshot,
    session_memory::SessionMemorySnapshot, source_question::MysqlQuestion,
};

use crate::facts::{
    EngineFact,
    recorded::{RecordedReads, recorded_reads},
};
use crate::telemetry::*;
use crate::{Observation, SnapshotDraft as Snapshot, source_id};
use culprit_model::error::Result;
use culprit_mysql_knowledge::galera::ClusterHealth;

/// Bind the owner's native catalog to the host's record, receipt and selected request carriers.
pub type MysqlFact =
    culprit_mysql_knowledge::facts::MysqlFact<Observation, CapturedOperationalRead, ActivityBlockingFocusResult>;

impl EngineFact {
    pub(super) fn statement_event_work(
        &self,
    ) -> Option<&culprit_mysql_knowledge::request_work::MysqlCurrentRequestWorkObservation> {
        let Self::Mysql(fact) = self else { return None };
        fact.current_request_work()
    }
}

/// Operations that bind the MySQL catalog to the host's authenticated capture and report unions.
pub(super) trait MysqlRecords: Sized {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion>;
    fn native_schedule(&self) -> Option<(&dyn crate::analysis::jobs::NativeSchedule, bool)>;
}

impl MysqlRecords for MysqlFact {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        match self {
            Self::MetadataLockContextScope(_) => Some(SourceReadQuestion::Mysql(MysqlQuestion::MetadataLockContext)),
            _ => None,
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

pub const GALERA: RecordedReads =
    recorded_reads!(Mysql, MysqlFact::Galera, culprit_mysql_knowledge::reads::sources::CLUSTER_HEALTH.name, Server);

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

impl crate::facts::EngineFact {
    pub fn metadata_lock_context(&self) -> Option<&crate::telemetry::MetadataLockContextDescription> {
        let Self::Mysql(fact) = self else { return None };
        fact.metadata_lock_context()
    }
}

impl From<MysqlErrorLogSnapshot> for EngineFact {
    fn from(snapshot: MysqlErrorLogSnapshot) -> Self {
        MysqlFact::ErrorLog(Box::new(snapshot)).into()
    }
}
