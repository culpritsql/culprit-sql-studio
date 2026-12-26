//! Single-source database reads bind their target, native clock and declared population
//! before either raw row admission or interpretation, including empty results.

use super::MssqlFact;
use crate::{
    authority::invalid,
    backup_history::BackupHistoryRead,
    columnstore_rowgroups::ColumnstoreRowgroupRead,
    dataset::MssqlDataset,
    facts::snapshot::{FactIn, OwnSource},
    operations::{full_text_populations::FullTextPopulationRead, table_memory::TableMemoryRead},
};
use culprit_model::{Result, SourceContinuity};
use culprit_protocol::{
    CollectionStop, DatasetFields, NativeReadContext, StateSnapshotDescription,
    activity::{ActivityLock, RequestPoint, RequestSession},
    own_rows::HostRow,
    saved_report::OwnRead,
    source_observation::CollectionSource,
};

pub enum SelectedRead<'a> {
    BackupHistory(BackupHistoryRead<'a>),
    ColumnstoreRowgroups(ColumnstoreRowgroupRead<'a>),
    FullTextPopulations(FullTextPopulationRead<'a>),
    TableMemory(TableMemoryRead<'a>),
}

impl<N: RequestSession, L: ActivityLock, Source, Row> MssqlFact<RequestPoint<N, L>, Source, Row> {
    pub fn selected_read<'a, D: From<MssqlDataset> + PartialEq>(
        &'a self,
        snapshot: &'a StateSnapshotDescription<DatasetFields<D>>,
        source: &impl CollectionSource,
    ) -> Result<SelectedRead<'a>> {
        let (target, partition) = source.target_partition();
        let context = snapshot.read_context(target, partition, self.scope_database_writable());
        self.bound(snapshot, context, source.source_name(), source.continuity())
    }

    fn bound<'a, D: From<MssqlDataset> + PartialEq>(
        &'a self,
        snapshot: &'a StateSnapshotDescription<DatasetFields<D>>,
        context: NativeReadContext,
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
    pub fn contains<Request, Source, Row>(&self, point: &MssqlFact<Request, Source, Row>) -> bool {
        match (self, point) {
            (Self::BackupHistory(read), MssqlFact::MssqlBackupHistory(point)) => read.contains(point),
            (Self::ColumnstoreRowgroups(read), MssqlFact::MssqlColumnstoreRowgroup(point)) => read.contains(point),
            (Self::FullTextPopulations(read), MssqlFact::MssqlFullTextPopulation(point)) => read.contains(point),
            (Self::TableMemory(read), MssqlFact::MssqlTableMemory(point)) => read.contains(point),
            _ => false,
        }
    }
}

/// The one source that a capture asked, with the scope that it recorded.
pub fn selected_read<Source: OwnSource>(source: &Source) -> Result<SelectedRead<'_>> {
    let scope: Option<&FactIn<Source::Row>> = source.lend();
    let (Some(scope), Some(snapshot)) = (scope, source.operational_header()) else {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    };
    scope.selected_read(snapshot, source)
}

/// The same for a capture that the host lends. What `explain` makes of the read outlives it.
pub(crate) fn lent_read<Row: HostRow, Made>(
    read: &OwnRead<'_, FactIn<Row>>,
    explain: impl FnOnce(SelectedRead<'_>) -> Result<Made>,
) -> Result<Made> {
    let Some(scope) = read.scope else { return invalid() };
    explain(scope.bound(&read.header(), read.context.clone(), read.source, read.continuity)?)
}
