//! Bind the closed fact union to the SQL Server owner. This is called by partition admission,
//! so it must never re-enter validation of the enclosing collection.
use super::{CollectionDescription, Result};
use crate::{facts::EngineFact, telemetry::SourceObservation};
use culprit_model::locate_error;
use culprit_mssql::facts::selected::SelectedRead;
use culprit_protocol::CollectionStop;

impl CollectionDescription {
    pub(crate) fn selected_mssql_read(&self) -> Result<SelectedRead<'_>> {
        let SourceObservation::Snapshot { snapshot, header: None, scope: Some(EngineFact::Mssql(scope)) } =
            &self.observation
        else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };
        scope.selected_read(snapshot, self)
    }
}
