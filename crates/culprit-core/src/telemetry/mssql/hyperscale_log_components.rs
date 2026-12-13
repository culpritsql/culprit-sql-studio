//! Native component reports are separate limits, rates and unapplied-log distances, never throughput or cause.
use crate::telemetry::NativeDataset;
#[cfg(test)]
export_bindings!(HyperscaleLogComponentRead,);

use super::{CollectionDescription, NativeReadContext, Result, SnapshotDataset};
use crate::telemetry::TelemetryCollection;
use culprit_model::error::Error;
use culprit_mssql::resources::hyperscale_log_components::HyperscaleLogComponent;
use culprit_mssql::resources::hyperscale_log_components::{ComponentPoint, ComponentRead};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::CollectionStop;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub(crate) fn component_fits_source(point: &HyperscaleLogComponent, source: &CollectionDescription) -> bool {
    source.observation.collection()
        == TelemetryCollection::Snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::HyperscaleLogComponents,
        )))
        && source.target.database().is_some_and(|database| point.fits_database(database))
}

/// Preserve the original logical namespace and its independently declared execution context once.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
pub struct HyperscaleLogComponentRead {
    pub description: Box<CollectionDescription>,
    pub observations: Vec<crate::Observation>,
    pub read_complete: bool,
}
impl HyperscaleLogComponentRead {
    pub fn from_source(
        source: &CollectionDescription,
        observations: Vec<crate::Observation>,
        read_complete: bool,
    ) -> Result<Self> {
        let read = Self { description: Box::new(source.clone()), observations, read_complete };
        read.is_valid().then_some(read).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
    pub fn context(&self) -> Result<NativeReadContext> {
        self.description.snapshot_read_context()
    }
    pub fn is_valid(&self) -> bool {
        self.native().is_ok()
    }

    pub(crate) fn native(&self) -> Result<ComponentRead<'_>> {
        component_read(&self.description, self.observations.iter(), self.read_complete)
    }
}

pub(crate) fn component_read<'a>(
    description: &'a CollectionDescription,
    observations: impl IntoIterator<Item = &'a crate::Observation>,
    read_complete: bool,
) -> Result<ComponentRead<'a>> {
    let context = description.snapshot_read_context()?;
    let header = description
        .observation
        .snapshot()
        .filter(|header| {
            header.dataset == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::HyperscaleLogComponents))
        })
        .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let [coverage] = header.sources.as_slice() else { return Err(culprit_model::locate_error!(invalid())) };
    let points = observations
        .into_iter()
        .map(|row| {
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::HyperscaleLogComponent(point),
            )) = &row.body
            else {
                return Err(culprit_model::locate_error!(invalid()));
            };
            if !row.is_valid() || row.source != coverage.source {
                return Err(culprit_model::locate_error!(invalid()));
            }
            Ok(ComponentPoint { key: &row.key, component: point })
        })
        .collect::<Result<Vec<_>>>()?;
    ComponentRead::from_original(context, description.observation.execution_context(), coverage, points, read_complete)
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
