//! SQL Server pressure readings retain exact counter rows and the scope where each was observed.
pub mod history;
pub mod sample;
pub mod signals;
use super::{instance::InstanceResourceRead, log_rates::ConfiguredLogRateRead};
use crate::activity::WaitSample;
use culprit_model::{StateSourceCoverage, native_counters::NativeCounterSet, resources::Pressure};
use culprit_protocol::ObservationReadContext;

#[derive(Default)]
pub struct PressureReadings {
    pub base: Pressure,
    pub replication: Option<Box<crate::replication::scan::ReplicationRead>>,
    pub grants: Vec<crate::plan_cache::grants::StatementGrantRead>,
    pub request_memory: Option<crate::request_work::memory::NativeRequestMemory>,
    pub instance_resources: Option<Box<InstanceResourceRead>>,
    pub configured_log_rates: Option<Box<ConfiguredLogRateRead>>,
    pub wait_counters: Option<WaitCounterRead>,
    pub resource_counters: Option<Vec<NativeCounterSet>>,
}

#[derive(Clone)]
pub struct WaitCounterRead {
    pub context: Option<ObservationReadContext>,
    pub coverage: StateSourceCoverage,
    pub observations: Vec<WaitSample>,
}
