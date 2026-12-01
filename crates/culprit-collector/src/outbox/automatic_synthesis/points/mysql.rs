use super::PointFamily;
use culprit_core::telemetry::MysqlDataset;

pub(super) fn point_family(dataset: MysqlDataset) -> Option<PointFamily> {
    match dataset {
        MysqlDataset::GroupReplication | MysqlDataset::Galera => Some(PointFamily::ReplicationGroup),
        _ => None,
    }
}
