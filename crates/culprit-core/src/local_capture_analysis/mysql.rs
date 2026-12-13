use super::LocalCaptureReadPlan as Plan;
use crate::telemetry::{MysqlDataset, SnapshotDataset as Dataset};
use culprit_mysql_knowledge::replication_reports::{galera::GaleraReport, group_replication::GroupReplicationReport};
native_analyses!(
    MysqlCaptureAnalysis, MysqlSnapshotReport,
    specialized {
    },
    snapshots {
        GroupReplication(GroupReplicationReport) => Plan::Snapshot(&[Dataset::Mysql(MysqlDataset::GroupReplication)]),
        Galera(GaleraReport) => Plan::Snapshot(&[Dataset::Mysql(MysqlDataset::Galera)]),
    }
);
