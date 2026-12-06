//! Each native cleanup source retains its own acquisition bounds; separate reads are never an atomic owner join.
use super::{ObservationBody, ObservationBounds};
use crate::Observation;
use crate::telemetry::valid_key;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

pub const MAX_CLEANUP_OBSERVATIONS: usize = 10_000;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct CleanupSnapshot {
    pub source: String,
    pub observed_from: String,
    pub observed_until: String,
    pub observations: Vec<crate::Observation>,
}

impl CleanupSnapshot {
    pub fn is_valid(&self) -> bool {
        let mut keys = BTreeSet::new();
        valid_key(&self.source)
            && ObservationBounds::new(&self.observed_from, &self.observed_until).is_some()
            && self.observations.len() <= MAX_CLEANUP_OBSERVATIONS
            && self.observations.iter().all(|row| {
                row.source == self.source
                    && row.is_valid()
                    && matches!(
                        &row.body,
                        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                            crate::facts::MssqlFact::MssqlCleanupHorizon(_)
                        )) | crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                            crate::facts::MssqlFact::MssqlPersistentVersionStore(_)
                        ))
                    )
                    && keys.insert(&row.key)
            })
    }
}

#[cfg(test)]
mod tests;
