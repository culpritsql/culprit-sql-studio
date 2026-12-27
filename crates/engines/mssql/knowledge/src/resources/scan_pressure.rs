//! SQL Server pressure readings retain exact counter rows and the scope where each was observed.
pub mod history;
pub mod sample;
pub mod signals;
use super::{instance::InstanceResourceRead, log_rates::ConfiguredLogRateRead};
use culprit_model::{native_counters::NativeCounterSet, resources::Pressure};
use culprit_protocol::wait_semantics::snapshot::WaitCounterSnapshot;
use std::convert::Infallible;

#[derive(Default)]
pub struct PressureReadings {
    pub base: Pressure,
    pub replication: Option<Box<crate::replication::scan::ReplicationRead>>,
    pub grants: Vec<crate::plan_cache::grants::StatementGrantRead>,
    pub request_memory: Option<crate::request_work::memory::NativeRequestMemory>,
    pub instance_resources: Option<Box<InstanceResourceRead>>,
    pub configured_log_rates: Option<Box<ConfiguredLogRateRead>>,
    /// A scan reads the counters of its own database or server, which need no proof.
    pub wait_counters: Option<WaitCounterSnapshot<Infallible>>,
    pub resource_counters: Option<Vec<NativeCounterSet>>,
}
