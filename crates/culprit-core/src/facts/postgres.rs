//! PostgreSQL and TimescaleDB native facts (`PostgresFact`).

use crate::{Observation, facts::EngineFact, telemetry::*};
use culprit_postgres_knowledge::maintenance_progress::PostgresMaintenanceProgressObservation;

/// The facts of a scan, by the names that PostgreSQL gives them.
pub use culprit_postgres_knowledge::facts::scan;

/// Compose the owner's native tags with the host's checked activity and receipt carriers.
pub type PostgresFact = culprit_postgres_knowledge::facts::rows::FactIn<Observation>;

impl CollectionDescription {
    pub fn maintenance_progress_in_blocking(&self) -> Option<&PostgresMaintenanceProgressObservation> {
        match &self.observation {
            SourceObservation::Activity {
                header: Some(ActivityCaptureHeader::FocusedBlocking { .. }),
                scope: Some(EngineFact::Postgres(PostgresFact::BlockingMaintenanceProgress(point))),
                ..
            } => Some(point),
            _ => None,
        }
    }
}

impl crate::TableStat {
    pub fn hypertable(&self) -> Option<&culprit_postgres_knowledge::timescale::HypertableStorage> {
        self.own()
    }
}
