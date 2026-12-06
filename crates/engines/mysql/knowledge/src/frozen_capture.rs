//! The selected native rows and coverage before the host binds a retained snapshot.

use crate::{
    galera::{MariadbGaleraMetadata, MariadbGaleraPoint},
    group_replication::{MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint},
    native_failures::error_log::MysqlErrorLogSnapshot,
    session_memory::SessionMemorySnapshot,
};
use culprit_model::{SharedResourceIdentity, StateSourceCoverage};

pub enum FrozenCapture {
    ErrorLog {
        snapshot: MysqlErrorLogSnapshot,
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
}

/// The member and process whose original observation produced these rows.
pub struct InstanceCapture {
    pub member: SharedResourceIdentity,
    pub process_epoch: String,
    pub observed_from: String,
    pub observed_until: String,
}
