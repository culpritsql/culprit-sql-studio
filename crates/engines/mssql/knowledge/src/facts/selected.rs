//! Single-source database reads bind their target, native clock and declared population
//! before either raw row admission or interpretation, including empty results.

use super::MssqlFact;
use crate::{
    authority::invalid,
    backup_history::BackupHistoryRead,
    columnstore_rowgroups::ColumnstoreRowgroupRead,
    dataset::MssqlDataset,
    facts::snapshot::{FactIn, OwnSource},
    operations::full_text_populations::FullTextPopulationRead,
    reads::selected::AnyOriginal,
};
use culprit_model::{Result, SourceContinuity, StateSourceCoverage};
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
    /// Of a selected read in the table.
    About(AnyOriginal<'a>),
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
        let coverage = source_coverage(self, snapshot, source, continuity)?;
        if let Some(scope) = self.read_scope() {
            return scope.original(context, coverage).map(SelectedRead::About);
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
            _ => invalid(),
        }
    }
}

/// What the only source of the capture says, if the scope can have come with it.
pub(crate) fn source_coverage<
    'a,
    N: RequestSession,
    L: ActivityLock,
    Source,
    Row,
    D: From<MssqlDataset> + PartialEq,
>(
    scope: &MssqlFact<RequestPoint<N, L>, Source, Row>,
    snapshot: &'a StateSnapshotDescription<DatasetFields<D>>,
    source: &str,
    continuity: &SourceContinuity,
) -> Result<&'a StateSourceCoverage> {
    let [coverage] = snapshot.sources.as_slice() else { return invalid() };
    if coverage.source != source
        || *continuity != SourceContinuity::Unverified
        || !scope.snapshot_scope_covers_request(snapshot)
    {
        return invalid();
    }
    Ok(coverage)
}

impl SelectedRead<'_> {
    pub fn contains<Session: RequestSession, Lock: ActivityLock, Source, Row>(
        &self,
        point: &MssqlFact<RequestPoint<Session, Lock>, Source, Row>,
    ) -> bool {
        match (self, point) {
            (Self::BackupHistory(read), MssqlFact::MssqlBackupHistory(point)) => read.contains(point),
            (Self::ColumnstoreRowgroups(read), MssqlFact::MssqlColumnstoreRowgroup(point)) => read.contains(point),
            (Self::FullTextPopulations(read), MssqlFact::MssqlFullTextPopulation(point)) => read.contains(point),
            (Self::About(read), point) => point.read_row().is_some_and(|row| read.holds(row.as_any())),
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
