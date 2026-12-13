//! Single-source database reads bind their target, native clock and declared population
//! before either raw row admission or interpretation, including empty results.

use super::MssqlFact;
use crate::{
    authority::invalid,
    backup_history::BackupHistoryRead,
    columnstore_rowgroups::ColumnstoreRowgroupRead,
    dataset::MssqlDataset,
    operations::{full_text_populations::FullTextPopulationRead, table_memory::TableMemoryRead},
};
use culprit_model::{Result, SourceContinuity};
use culprit_protocol::{
    CollectionTarget, DatasetFields, SourcePartition, StateSnapshotDescription,
    activity::{ActivityLock, RequestPoint, RequestSession},
};

pub enum SelectedRead<'a> {
    BackupHistory(BackupHistoryRead<'a>),
    ColumnstoreRowgroups(ColumnstoreRowgroupRead<'a>),
    FullTextPopulations(FullTextPopulationRead<'a>),
    TableMemory(TableMemoryRead<'a>),
}

impl<N: RequestSession, L: ActivityLock, Source, Row, Session> MssqlFact<RequestPoint<N, L>, Source, Row, Session> {
    pub fn selected_read<'a, D: From<MssqlDataset> + PartialEq>(
        &'a self,
        snapshot: &'a StateSnapshotDescription<DatasetFields<D>>,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
        continuity: &SourceContinuity,
    ) -> Result<SelectedRead<'a>> {
        let [coverage] = snapshot.sources.as_slice() else { return invalid() };
        if coverage.source != source
            || *continuity != SourceContinuity::Unverified
            || !self.snapshot_scope_covers_request(snapshot)
        {
            return invalid();
        }
        let context = snapshot.read_context(target, partition, self.scope_database_writable());
        match self {
            Self::BackupHistoryScope { scope, .. } => {
                BackupHistoryRead::from_original(context, scope, coverage).map(SelectedRead::BackupHistory)
            }
            Self::ColumnstoreRowgroupsScope { target, index_type, .. } => {
                ColumnstoreRowgroupRead::from_original(context, target, *index_type, coverage)
                    .map(SelectedRead::ColumnstoreRowgroups)
            }
            Self::FullTextPopulationsScope { target, metadata, .. } => {
                FullTextPopulationRead::from_original(context, target, metadata, coverage)
                    .map(SelectedRead::FullTextPopulations)
            }
            Self::TableMemoryScope { target, metadata, .. } => {
                TableMemoryRead::from_original(context, target, metadata, coverage, snapshot.records)
                    .map(SelectedRead::TableMemory)
            }
            _ => invalid(),
        }
    }
}

impl SelectedRead<'_> {
    pub fn contains<Request, Source, Row, Session>(&self, point: &MssqlFact<Request, Source, Row, Session>) -> bool {
        match (self, point) {
            (Self::BackupHistory(read), MssqlFact::MssqlBackupHistory(point)) => read.contains(point),
            (Self::ColumnstoreRowgroups(read), MssqlFact::MssqlColumnstoreRowgroup(point)) => read.contains(point),
            (Self::FullTextPopulations(read), MssqlFact::MssqlFullTextPopulation(point)) => read.contains(point),
            (Self::TableMemory(read), MssqlFact::MssqlTableMemory(point)) => read.contains(point),
            _ => false,
        }
    }
}
