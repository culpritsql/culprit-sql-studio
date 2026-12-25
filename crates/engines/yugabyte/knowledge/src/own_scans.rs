//! What the checks do with each saved capture of YugabyteDB, for a scan that runs without a server.

use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_protocol::{
    DatasetFields::*,
    saved_scan::{SavedScans, SavedSource, ScanAnswer, ScanUse, ServerRead},
};
use std::convert::Infallible;

use crate::evidence::YugabyteFact;

impl<Read: 'static, Source: 'static, Row: 'static> SavedScans<Source, Row> for YugabyteFact<Read> {
    type Recorded = Infallible;

    fn use_in_scan(source: SavedSource<Infallible>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::Activity => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
            SavedSource::QueryHistory | SavedSource::ResourceHistory | SavedSource::DeadlockHistory => {
                ScanUse::NotCollected
            }
            SavedSource::Snapshot(dataset) => match dataset {
                StatementCounters | Settings | Tables | Indexes | Columns | Statistics | ForeignKeys
                | CheckConstraints | Triggers | Partitions => ScanUse::Shared,
                StatementDefinitions | RetainedPlans | Objects => ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures),
                MaintenanceProgress => ScanUse::EvidenceOnly(EvidenceUse::Report),
                Operational => ScanUse::awaits([]),
                Sequences
                | Cleanup
                | Replication
                | CurrentRequestWork
                | ReadableSecondaryRecovery
                | NativeFailures
                | Jobs => ScanUse::NotCollected,
                Native(dataset) => match dataset {},
            },
        }
    }

    fn read_of_a_server(_: SavedSource<Infallible>) -> Option<ServerRead<Self, Source, Row>> {
        None
    }
}
