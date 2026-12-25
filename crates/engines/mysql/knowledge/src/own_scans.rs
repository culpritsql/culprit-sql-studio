//! What the checks do with each saved capture of MySQL and MariaDB, for a scan that runs without a server.

use crate::{capture_dataset::MysqlCaptureDataset, check_list::MysqlCheck, facts::MysqlFact};
use culprit_check_kit::{ListedCheck, SharedCheck};
use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_protocol::{
    DatasetFields::*,
    saved_scan::{SavedScans, SavedSource, ScanAnswer, ScanUse},
};
use std::convert::Infallible;

impl<Observed, Read, Focus, Source: 'static, Row: 'static> SavedScans<Source, Row> for MysqlFact<Observed, Read, Focus>
where
    Self: 'static,
{
    type Dataset = MysqlCaptureDataset;
    type Recorded = Infallible;

    fn use_in_scan(source: SavedSource<MysqlCaptureDataset>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::DeadlockHistory => ScanUse::Shared,
            SavedSource::Activity => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
            SavedSource::QueryHistory | SavedSource::ResourceHistory => ScanUse::NotCollected,
            SavedSource::Snapshot(dataset) => match dataset {
                StatementCounters | Settings | Sequences | Tables | Indexes | Columns | Statistics | ForeignKeys
                | CheckConstraints | Triggers | Partitions => ScanUse::Shared,
                StatementDefinitions | Objects => ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures),
                CurrentRequestWork | NativeFailures => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
                Jobs => ScanUse::EvidenceOnly(EvidenceUse::Report),
                Operational => ScanUse::awaits([MysqlCheck::RowLockWaits.id()]),
                Cleanup => ScanUse::awaits([SharedCheck::HeldCleanup.id()]),
                Replication => ScanUse::awaits([SharedCheck::ReplicaLag.id()]),
                ReadableSecondaryRecovery | MaintenanceProgress | RetainedPlans => ScanUse::NotCollected,
                Native(dataset) => match dataset {
                    MysqlCaptureDataset::Galera | MysqlCaptureDataset::GroupReplication => {
                        ScanUse::awaits([MysqlCheck::ClusterHealth.id()])
                    }
                    MysqlCaptureDataset::SessionMemory => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
                    MysqlCaptureDataset::RuntimeDistributions => ScanUse::EvidenceOnly(EvidenceUse::Report),
                },
            },
        }
    }
}
