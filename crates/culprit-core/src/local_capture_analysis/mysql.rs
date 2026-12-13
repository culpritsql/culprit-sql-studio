use super::LocalCaptureReadPlan as Plan;
use crate::telemetry::NativeDataset;
use crate::telemetry::SnapshotDataset as Dataset;
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
use culprit_mysql_knowledge::replication_reports::{galera::GaleraReport, group_replication::GroupReplicationReport};
native_analyses!(
    MysqlCaptureAnalysis, MysqlSnapshotReport,
    specialized {
    },
    snapshots {
        GroupReplication(GroupReplicationReport) => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mysql(MysqlDataset::GroupReplication))]),
        Galera(GaleraReport) => Plan::Snapshot(&[Dataset::Native(NativeDataset::Mysql(MysqlDataset::Galera))]),
    }
);
