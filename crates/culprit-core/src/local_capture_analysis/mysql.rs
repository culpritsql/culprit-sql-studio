use super::LocalCaptureReadPlan as Plan;
use super::{GaleraReport, GroupReplicationReport};
use crate::telemetry::{MysqlDataset, SnapshotDataset as Dataset};
native_analyses!(
    MysqlCaptureAnalysis, MysqlSnapshotReport,
    specialized {
    },
    snapshots {
        GroupReplication(GroupReplicationReport) => Plan::Snapshot(&[Dataset::Mysql(MysqlDataset::GroupReplication)]),
        Galera(GaleraReport) => Plan::Snapshot(&[Dataset::Mysql(MysqlDataset::Galera)]),
    }
);
