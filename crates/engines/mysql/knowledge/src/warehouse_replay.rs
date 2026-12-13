//! Native dataset selection for warehouse replay.

pub const SESSION_MEMORY_READ: culprit_protocol::OperationalWindowRead =
    culprit_protocol::OperationalWindowRead::SessionMemory;

impl crate::capture_dataset::MysqlCaptureDataset {
    pub fn warehouse_operational_read(self) -> Option<culprit_protocol::OperationalWindowRead> {
        (self == Self::SessionMemory).then_some(SESSION_MEMORY_READ)
    }
}

#[cfg(test)]
#[test]
fn only_session_memory_populates_the_session_window() {
    use crate::capture_dataset::MysqlCaptureDataset;
    assert!(matches!(
        MysqlCaptureDataset::SessionMemory.warehouse_operational_read(),
        Some(culprit_protocol::OperationalWindowRead::SessionMemory)
    ));
    for other in
        [MysqlCaptureDataset::GroupReplication, MysqlCaptureDataset::RuntimeDistributions, MysqlCaptureDataset::Galera]
    {
        assert!(other.warehouse_operational_read().is_none());
    }
}
