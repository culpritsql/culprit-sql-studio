//! What the checks do with each saved capture of SQLite, for a scan that runs without a server.

use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_protocol::{
    DatasetFields::*,
    saved_scan::{SavedScans, SavedSource, ScanAnswer, ScanUse, ServerRead},
};
use std::convert::Infallible;

use crate::evidence::SqliteFact;

impl<Source: 'static, Row: 'static> SavedScans<Source, Row> for SqliteFact {
    type Recorded = Infallible;

    fn use_in_scan(source: SavedSource<Infallible>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::QueryHistory
            | SavedSource::ResourceHistory
            | SavedSource::DeadlockHistory
            | SavedSource::Activity => ScanUse::NotCollected,
            SavedSource::Snapshot(dataset) => match dataset {
                Operational => ScanUse::Registered,
                Settings | Tables | Indexes | Columns | Statistics | ForeignKeys | Triggers | Sequences => {
                    ScanUse::Shared
                }
                Objects => ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures),
                StatementCounters
                | StatementDefinitions
                | Cleanup
                | Replication
                | CurrentRequestWork
                | ReadableSecondaryRecovery
                | NativeFailures
                | Jobs
                | CheckConstraints
                | MaintenanceProgress
                | Partitions
                | RetainedPlans => ScanUse::NotCollected,
                Native(dataset) => match dataset {},
            },
        }
    }

    fn read_of_a_server(_: SavedSource<Infallible>) -> Option<ServerRead<Self, Source, Row>> {
        None
    }
}
