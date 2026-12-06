//! An exact native instance and the reads that instance supports.

use culprit_model::SharedResourceIdentity;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InstanceRead {
    NativeFailures,
    SessionMemory,
    GroupReplication,
    Galera,
    ThreadPool,
}

pub struct DiscoveredInstance {
    pub identity: SharedResourceIdentity,
    pub reads: Vec<InstanceRead>,
    pub observed_at: String,
}
