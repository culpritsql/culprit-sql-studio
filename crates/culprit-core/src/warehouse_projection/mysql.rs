use crate::telemetry::{MysqlDataset, SnapshotDataset};
use culprit_protocol::OperationalWindowRead;

pub(super) fn operational_read(dataset: SnapshotDataset) -> Option<OperationalWindowRead> {
    (dataset == SnapshotDataset::Mysql(MysqlDataset::SessionMemory)).then_some(OperationalWindowRead::SessionMemory)
}
