//! What the checks do with each saved capture of SQLite, for a scan that runs without a server.

use culprit_model::{Capability, Source as DeclaredSource, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    DatasetFields::*,
    saved_scan::{
        CaptureSubject, OnlyLive, RowsBySource, SavedIndexReads, SavedScans, SavedSource, ScanAnswer, ScanUse,
        rows_by_source,
    },
};
use std::convert::Infallible;

use crate::{evidence::SqliteFact, reads::FileDataset};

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

    fn use_for_a_server(_: SavedSource<Infallible>) -> Option<ScanAnswer<Self, Source, Row>> {
        None
    }

    fn supplies(_: SavedSource<Infallible>) -> &'static [DeclaredSource] {
        &[]
    }

    fn only_live(capability: Capability) -> Option<OnlyLive> {
        (capability == Capability::QueryPlans).then_some(OnlyLive::NoSavedPlans)
    }

    fn index_reads() -> Option<SavedIndexReads> {
        None
    }

    fn rows(source: SavedSource<Infallible>, _: CaptureSubject) -> RowsBySource {
        match source {
            SavedSource::Snapshot(Operational) => rows_by_source([FileDataset::Operational.read().source], &[]),
            _ => RowsBySource::new(),
        }
    }
}
