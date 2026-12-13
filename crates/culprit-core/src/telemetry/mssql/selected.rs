//! Bind the closed fact union to the SQL Server owner. This is called by partition admission,
//! so it must never re-enter validation of the enclosing collection.
use super::{CollectionDescription, Result};
use crate::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
    telemetry::{SnapshotDataset, SourceObservation},
};
use culprit_model::{StateSourceCoverage, locate_error};
use culprit_mssql::facts::selected::SelectedRead;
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

    /// A named operational point may share its capture with other sources.
    /// Check the selected row's native key and refuse a second point before
    /// borrowing the fact. The owner interprets an absent body using coverage.
    pub(super) fn operational_mssql_point<'row>(
        &self,
        name: &str,
        rows: impl IntoIterator<Item = &'row Observation>,
    ) -> Result<(&StateSourceCoverage, Option<&'row MssqlFact>)> {
        let invalid = || CollectionStop::InvalidPage.error();
        let coverage = self
            .observation
            .snapshot()
            .filter(|header| header.dataset == SnapshotDataset::Operational)
            .and_then(|header| header.sources.iter().find(|source| source.source == name))
            .ok_or_else(|| locate_error!(invalid()))?;
        let mut selected = rows.into_iter().filter(|row| row.source == name);
        let Some(row) = selected.next() else { return Ok((coverage, None)) };
        if selected.next().is_some() || !row.is_valid() {
            return Err(locate_error!(invalid()));
        }
        let ObservationBody::Engine(EngineFact::Mssql(point)) = &row.body else {
            return Err(locate_error!(invalid()));
        };
        Ok((coverage, Some(point)))
    }
}
