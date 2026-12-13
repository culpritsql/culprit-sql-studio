//! Lend the concrete union's original points to SQL Server's pool admission.
use crate::{
    Observation, ObservationBody,
    facts::{EngineFact, MssqlFact},
};
use culprit_mssql::resources::pool::operational::{PoolPoint, PoolSample};

impl PoolSample for Observation {
    fn pool_point(&self) -> Option<PoolPoint<'_>> {
        match &self.body {
            ObservationBody::CounterSet(counters) => Some(PoolPoint::Counters(counters)),
            ObservationBody::OperationalSpace(space) => Some(PoolPoint::Space(space)),
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::FileIo(file))) => Some(PoolPoint::FileIo(file)),
            _ => None,
        }
    }
}
