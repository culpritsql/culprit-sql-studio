//! What the checks do with each saved capture of ClickHouse, for a scan that runs without a server.

use culprit_model::{Source as DeclaredSource, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    DatasetFields::*,
    saved_scan::{SavedScans, SavedSource, ScanAnswer, ScanUse},
};
use std::convert::Infallible;

use crate::{
    evidence::ClickhouseFact,
    reads::{DeclaredRead, WorkloadLog},
};

impl<Source: 'static, Row: 'static> SavedScans<Source, Row> for ClickhouseFact {
    type Recorded = Infallible;

    fn use_in_scan(source: SavedSource<Infallible>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::Activity => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
            SavedSource::QueryHistory | SavedSource::ResourceHistory | SavedSource::DeadlockHistory => {
                ScanUse::NotCollected
            }
            SavedSource::Snapshot(dataset) => match dataset {
                Operational => ScanUse::Registered,
                CurrentRequestWork => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
                StatementCounters
                | StatementDefinitions
                | Sequences
                | Cleanup
                | Replication
                | Settings
                | ReadableSecondaryRecovery
                | NativeFailures
                | Jobs
                | Tables
                | ForeignKeys
                | Columns
                | Statistics
                | Indexes
                | CheckConstraints
                | MaintenanceProgress
                | Objects
                | Triggers
                | Partitions
                | RetainedPlans => ScanUse::NotCollected,
                Native(dataset) => match dataset {},
            },
        }
    }

    fn use_for_a_server(_: SavedSource<Infallible>) -> Option<ScanAnswer<Self, Source, Row>> {
        None
    }

    fn supplies(source: SavedSource<Infallible>) -> &'static [DeclaredSource] {
        match source {
            SavedSource::Snapshot(Operational) => &[WorkloadLog::READ.source],
            _ => &[],
        }
    }
}
