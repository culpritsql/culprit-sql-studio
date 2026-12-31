//! The selected native rows and coverage before the host binds a retained snapshot.

use crate::{
    conflict_losers::ConflictLosers,
    galera::{MariadbGaleraMetadata, MariadbGaleraPoint},
    group_replication::{MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint},
    jobs::EventAcquisition,
    member_log::GroupMemberLog,
    native_failures::error_log::MysqlErrorLogSnapshot,
    replica_writers::ReplicaWriters,
    request_work::MysqlCurrentRequestRead,
    session_memory::SessionMemorySnapshot,
    thread_pool::{MariadbThreadGroup, sessions::ThreadGroupSession},
};
use culprit_model::{
    DatabaseIdentity, SharedResourceIdentity, StateSourceCoverage, workload::StatementRuntimeDistribution,
};

use crate::activity::MysqlActivityPoint;
use culprit_protocol::{DeadlockEvent, EventHistoryDescription, NativeReadContext, activity::ActivityFrame};

pub enum FrozenCapture {
    Blocking(Box<crate::blocking_capture::BlockingCapture>),
    ErrorLog {
        snapshot: MysqlErrorLogSnapshot,
        /// The run of the server that answered. An entry can be older.
        process_epoch: String,
        complete_scope: bool,
    },
    SessionMemory {
        snapshot: SessionMemorySnapshot,
        coverage: StateSourceCoverage,
    },
    Galera {
        owner: InstanceCapture,
        metadata: MariadbGaleraMetadata,
        point: Option<Box<MariadbGaleraPoint>>,
        coverage: StateSourceCoverage,
    },
    GroupReplication {
        owner: InstanceCapture,
        metadata: MysqlGroupReplicationMetadata,
        points: Vec<MysqlGroupReplicationPoint>,
        coverage: Vec<StateSourceCoverage>,
    },
    ThreadPool {
        owner: InstanceCapture,
        groups: Vec<MariadbThreadGroup>,
        coverage: StateSourceCoverage,
        /// Who runs a statement in the groups that stand still. `None` if none does.
        running: Option<Box<GroupSessionsRead>>,
    },
    MemberLog {
        owner: InstanceCapture,
        log: Box<GroupMemberLog>,
        coverage: StateSourceCoverage,
    },
    ConflictLosers {
        owner: InstanceCapture,
        found: Box<ConflictLosers>,
        coverage: StateSourceCoverage,
    },
    ReplicaWriters {
        execution: NativeReadContext,
        found: Box<ReplicaWriters>,
        coverage: StateSourceCoverage,
    },
    ScheduledEvents(Box<EventAcquisition>),
    RuntimeDistributions {
        database: DatabaseIdentity,
        observed_from: String,
        observed_until: String,
        points: Vec<StatementRuntimeDistribution>,
        coverage: Vec<StateSourceCoverage>,
    },
    Activity(Box<ActivityFrame<MysqlActivityPoint>>),
    CurrentRequest(Box<MysqlCurrentRequestRead>),
    Deadlocks {
        database: DatabaseIdentity,
        history: EventHistoryDescription,
        events: Vec<DeadlockEvent>,
    },
}

pub struct GroupSessionsRead {
    pub sessions: Vec<ThreadGroupSession>,
    pub coverage: StateSourceCoverage,
}

/// The member and process whose original observation produced these rows.
pub struct InstanceCapture {
    pub member: SharedResourceIdentity,
    pub process_epoch: String,
    pub observed_from: String,
    pub observed_until: String,
}

pub mod instance;
