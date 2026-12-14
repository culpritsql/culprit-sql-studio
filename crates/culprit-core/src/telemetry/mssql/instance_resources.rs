//! Bind the closed resource row and the admitted operational header. SQL Server
//! owns the selected populations and their distinct visibility and clock claims.
use super::{CollectionDescription, Result};
use crate::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
};
use culprit_model::locate_error;
use culprit_mssql::{
    operations::current::points::CurrentPoint,
    resources::{
        instance::{InstanceResourceRead, MssqlInstanceResourceObservation, report::operational::OperationalRead},
        sample::{ResourcePoint, ResourceSample},
    },
};
use culprit_protocol::CollectionStop;

impl ResourceSample for Observation {
    fn resource_point(&self) -> Option<ResourcePoint<'_>> {
        match &self.body {
            ObservationBody::CounterSet(counters) => Some(ResourcePoint::Counters(counters)),
            ObservationBody::CounterSample(gauge) => Some(ResourcePoint::Gauge(gauge)),
            ObservationBody::OperationalSpace(space) => Some(ResourcePoint::Space(space)),
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::FileIo(file))) => Some(ResourcePoint::FileIo(file)),
            ObservationBody::Engine(EngineFact::Mssql(fact)) => {
                MssqlInstanceResourceObservation::select(fact).map(ResourcePoint::Instance)
            }
            _ => None,
        }
    }
}

impl CollectionDescription {
    pub(crate) fn instance_operations<'source, 'rows>(
        &'source self,
        observations: impl IntoIterator<Item = &'rows Observation>,
        read_complete: bool,
    ) -> Result<OperationalRead<'source, 'rows, Observation>> {
        let header = self.observation.snapshot().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        OperationalRead::bind(
            header,
            self.snapshot_read_context()?,
            crate::telemetry::mssql_pool_current_authority(self)?,
            observations,
            read_complete,
        )
    }
}

pub fn instance_resource_read<'a>(
    source: &CollectionDescription,
    observations: impl IntoIterator<Item = &'a Observation>,
    read_complete: bool,
) -> Result<InstanceResourceRead> {
    source.instance_operations(observations, read_complete)?.aggregate()
}
