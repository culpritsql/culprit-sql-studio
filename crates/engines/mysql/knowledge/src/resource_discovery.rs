//! An exact native instance and the reads that instance supports.

use crate::reads::InstanceRead;
use culprit_model::SharedResourceIdentity;

pub struct DiscoveredInstance {
    pub identity: SharedResourceIdentity,
    pub reads: Vec<InstanceRead>,
    pub observed_at: String,
}
