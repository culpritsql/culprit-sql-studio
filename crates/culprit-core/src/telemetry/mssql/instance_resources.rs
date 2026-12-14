//! Bind the native point to the actual SQL Server capture and sampled source envelope.
use super::{CollectionDescription, Result};
use culprit_model::error::Error;
use culprit_mssql::resources::instance::{InstanceResourceRead, MssqlInstanceResourceObservation};
use culprit_protocol::CollectionStop;
use culprit_protocol::ObservationReadContext;

pub fn instance_resource_read<'a>(
    source: &CollectionDescription,
    observations: impl IntoIterator<Item = &'a crate::Observation>,
    read_complete: bool,
) -> Result<InstanceResourceRead> {
    let (coverage, observation) = source.operational_mssql_point::<MssqlInstanceResourceObservation>(observations)?;
    let read = InstanceResourceRead {
        context: ObservationReadContext::Native { context: Box::new(source.snapshot_read_context()?) },
        source: coverage.clone(),
        observation: observation.cloned().map(Box::new),
        read_complete,
    };
    read.is_valid().then_some(read).ok_or_else(|| culprit_model::locate_error!(invalid()))
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
