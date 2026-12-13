//! Bind the native point to the actual SQL Server capture and sampled source envelope.
use super::{CollectionDescription, Result, SnapshotDataset};
use culprit_model::error::Error;
pub use culprit_mssql::resources::instance::{
    INSTANCE_RESOURCES_SOURCE, InstanceResourceRead, MAX_INSTANCE_RESOURCE_GRANT_REQUESTS,
    MAX_INSTANCE_RESOURCE_PENDING_IOS, MAX_INSTANCE_RESOURCE_SCHEDULERS, MAX_INSTANCE_RESOURCE_WAITING_TASKS,
    MssqlInstanceMemoryPoint, MssqlInstanceResourceObservation, MssqlInstanceSchedulerPoint, MssqlIoWaitPoint,
    MssqlPendingIoPoint,
};
use culprit_protocol::CollectionStop;
use culprit_protocol::ObservationReadContext;

pub(crate) fn instance_resource_point_fits_source(
    point: &MssqlInstanceResourceObservation,
    source: &CollectionDescription,
) -> bool {
    source.observation.snapshot().is_some_and(|header| {
        header.dataset == SnapshotDataset::Operational
            && header.sources.iter().any(|coverage| {
                coverage.source == INSTANCE_RESOURCES_SOURCE
                    && coverage.records == 1
                    && (!coverage.complete_scope || point.has_complete_population())
            })
    }) && source.snapshot_read_context().is_ok_and(|context| point.matches_context(&context))
}

pub fn instance_resource_read(
    source: &CollectionDescription,
    observations: &[crate::Observation],
    read_complete: bool,
) -> Result<InstanceResourceRead> {
    let header = source.observation.snapshot().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    if header.dataset != SnapshotDataset::Operational {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let coverage = header
        .sources
        .iter()
        .find(|coverage| coverage.source == INSTANCE_RESOURCES_SOURCE)
        .ok_or_else(|| culprit_model::locate_error!(invalid()))?
        .clone();
    let mut points = observations.iter().filter(|row| row.source == INSTANCE_RESOURCES_SOURCE);
    let observation = points
        .next()
        .map(|row| {
            if !row.is_valid() {
                return Err(culprit_model::locate_error!(invalid()));
            }
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlInstanceResources(point),
            )) = &row.body
            else {
                return Err(culprit_model::locate_error!(invalid()));
            };
            Ok(point.clone())
        })
        .transpose()?;
    if points.next().is_some() {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let read = InstanceResourceRead {
        context: ObservationReadContext::Native { context: Box::new(source.snapshot_read_context()?) },
        source: coverage,
        observation,
        read_complete,
    };
    read.is_valid().then_some(read).ok_or_else(|| culprit_model::locate_error!(invalid()))
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
