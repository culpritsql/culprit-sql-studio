use crate::telemetry::NativeDataset;
use crate::telemetry::SnapshotDataset as Dataset;
use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
use culprit_mysql_knowledge::replication_reports::{galera::GaleraReport, group_replication::GroupReplicationReport};
native_analyses!(
    MysqlCaptureAnalysis, MysqlSnapshotReport,
    specialized {
    },
    snapshots {
        GroupReplication(GroupReplicationReport) => &[Dataset::Native(NativeDataset::Mysql(MysqlDataset::GroupReplication))];
            group_replication(All, crate::analysis::group_replication::explain, admitted = group_replication_in),
        Galera(GaleraReport) => &[Dataset::Native(NativeDataset::Mysql(MysqlDataset::Galera))];
            galera(All, crate::analysis::galera::explain, admitted = galera_in),
    }
);
