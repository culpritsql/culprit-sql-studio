//! PostgreSQL pressure keeps each original read alongside the shared measurements it supports.
use crate::{connection_outcomes::DatabaseOutcomes, replication::ReplicationRead, retention::RetentionSnapshot};
use culprit_model::native_counters::NativeCounterSet;

#[derive(Default)]
pub struct ScanPressure {
    pub base: culprit_model::resources::Pressure,
    pub native: PressureReads,
}
#[derive(Default)]
pub struct PressureReads {
    pub connection_outcomes: Option<DatabaseOutcomes>,
    pub replication: Option<ReplicationRead>,
    pub retention: Option<RetentionSnapshot>,
    pub resource_counters: Option<Vec<NativeCounterSet>>,
}
