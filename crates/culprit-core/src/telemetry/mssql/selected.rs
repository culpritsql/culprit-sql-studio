//! Bind the closed fact union to the SQL Server owner. This is called by partition admission,
//! so it must never re-enter validation of the enclosing collection.
use super::{CollectionDescription, Result};
use crate::{
    Observation, ObservationBody,
    facts::EngineFact,
    telemetry::{SnapshotDataset, SourceObservation},
};
use culprit_model::{StateSourceCoverage, locate_error};
use culprit_mssql::{facts::selected::SelectedRead, operations::current::points::CurrentPoint};
use culprit_protocol::CollectionStop;

impl CollectionDescription {
    pub(crate) fn selected_mssql_read(&self) -> Result<SelectedRead<'_>> {
        let SourceObservation::Snapshot { snapshot, header: None, scope: Some(EngineFact::Mssql(scope)) } =
            &self.observation
        else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };
        scope.selected_read(snapshot, &self.target, &self.partition, &self.source, &self.continuity)
    }

    fn current_coverage<P: CurrentPoint>(&self) -> Option<&StateSourceCoverage> {
        self.observation
            .snapshot()
            .filter(|header| header.dataset == SnapshotDataset::Operational)?
            .sources
            .iter()
            .find(|source| source.source == P::SOURCE)
    }

    pub(crate) fn accepts_current_point<P: CurrentPoint>(&self, point: &P) -> bool {
        let Some(coverage) = self.current_coverage::<P>() else { return false };
        self.snapshot_read_context()
            .is_ok_and(|context| P::valid_population(Some(&context), coverage, Some(point), true))
    }

    /// Check the selected row's native key and refuse a second point before
    /// borrowing it. The owner interprets an absent body using coverage.
    pub(super) fn operational_mssql_point<'row, P: CurrentPoint>(
        &self,
        rows: impl IntoIterator<Item = &'row Observation>,
    ) -> Result<(&StateSourceCoverage, Option<&'row P>)> {
        let invalid = || CollectionStop::InvalidPage.error();
        let coverage = self.current_coverage::<P>().ok_or_else(|| locate_error!(invalid()))?;
        let mut selected = rows.into_iter().filter(|row| row.source == P::SOURCE);
        let Some(row) = selected.next() else { return Ok((coverage, None)) };
        if selected.next().is_some() || !row.is_valid() {
            return Err(locate_error!(invalid()));
        }
        let ObservationBody::Engine(EngineFact::Mssql(point)) = &row.body else {
            return Err(locate_error!(invalid()));
        };
        let point = P::select(point).ok_or_else(|| locate_error!(invalid()))?;
        Ok((coverage, Some(point)))
    }
}
