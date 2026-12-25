//! What the checks do with each saved capture of MySQL and MariaDB, for a scan that runs without a server.

use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_protocol::{
    DatasetFields::*,
    saved_scan::{SavedScans, SavedSource, ScanAnswer, ScanUse},
};
use std::convert::Infallible;

use crate::{capture_dataset::MysqlCaptureDataset, facts::MysqlFact};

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
                Operational | Cleanup | Replication => ScanUse::EvidenceOnly(EvidenceUse::NoCheckYet),
                ReadableSecondaryRecovery | MaintenanceProgress | RetainedPlans => ScanUse::NotCollected,
                Native(dataset) => match dataset {
                    MysqlCaptureDataset::Galera | MysqlCaptureDataset::GroupReplication => {
                        ScanUse::EvidenceOnly(EvidenceUse::NoCheckYet)
                    }
                    MysqlCaptureDataset::SessionMemory => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
                    MysqlCaptureDataset::RuntimeDistributions => ScanUse::EvidenceOnly(EvidenceUse::Report),
                },
            },
        }
    }
}
