//! What the checks do with each saved capture of PostgreSQL, for a scan that runs without a server.

use crate::{check_list::PostgresCheck, facts::PostgresFact};
use culprit_check_kit::{ListedCheck, SharedCheck};
use culprit_model::derived_diagnosis::EvidenceUse;
use culprit_postgres_portable::capture::PostgresDataset;
use culprit_protocol::{
    DatasetFields::*,
    saved_scan::{SavedScans, SavedSource, ScanAnswer, ScanUse},
};
use std::convert::Infallible;

impl<Observed, Focus, Actor, Original, Conflicts, Replay, Source: 'static, Row: 'static> SavedScans<Source, Row>
    for PostgresFact<Observed, Focus, Actor, Original, Conflicts, Replay>
where
    Self: 'static,
{
    type Dataset = PostgresDataset;
    type Recorded = Infallible;

    fn use_in_scan(source: SavedSource<PostgresDataset>) -> ScanAnswer<Self, Source, Row> {
        match source {
            SavedSource::Activity => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
            SavedSource::QueryHistory | SavedSource::ResourceHistory | SavedSource::DeadlockHistory => {
                ScanUse::NotCollected
            }
            SavedSource::Snapshot(dataset) => match dataset {
                StatementCounters | Settings | Sequences | Tables | Indexes | Columns | Statistics | ForeignKeys
                | CheckConstraints | Triggers | Partitions => ScanUse::Shared,
                StatementDefinitions | Objects => ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures),
                CurrentRequestWork | ReadableSecondaryRecovery | NativeFailures => {
                    ScanUse::EvidenceOnly(EvidenceUse::Incidents)
                }
                Jobs | MaintenanceProgress => ScanUse::EvidenceOnly(EvidenceUse::Report),
                Operational => ScanUse::awaits([SharedCheck::ConnectionChurn.id(), PostgresCheck::MultixactAge.id()]),
                Cleanup => ScanUse::awaits([SharedCheck::HeldCleanup.id()]),
                Replication => ScanUse::awaits([SharedCheck::ReplicaLag.id()]),
                RetainedPlans => ScanUse::NotCollected,
                Native(dataset) => match dataset {
                    PostgresDataset::TransactionMetadata => ScanUse::EvidenceOnly(EvidenceUse::Incidents),
                },
            },
        }
    }
}
