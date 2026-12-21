//! Bind the closed resource row and the admitted operational header. SQL Server
//! owns the selected populations and their distinct visibility and clock claims.
use super::{CollectionDescription, Result};
use crate::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
};
use culprit_mssql::{
    operations::current::points::CurrentPoint,
    resources::{
        instance::{InstanceResourceRead, MssqlInstanceResourceObservation, report::operational::OperationalRead},
        sample::{ResourcePoint, ResourceSample},
    },
};
use culprit_protocol::captured_snapshot::VerifiedPopulation;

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

pub(crate) fn instance_operations(
    population: VerifiedPopulation<'_, CollectionDescription, Observation>,
) -> Result<OperationalRead<'_, Observation>> {
    let authority = crate::telemetry::mssql_pool_current_authority(population.source())?;
    OperationalRead::bind(population, authority)
}

pub fn instance_resource_read<'a>(
    source: &'a CollectionDescription,
    observations: impl IntoIterator<Item = &'a Observation>,
    read_complete: bool,
) -> Result<InstanceResourceRead> {
    instance_operations(VerifiedPopulation::bind(source, observations, read_complete)?)?.aggregate()
}
