//! Native families sampled for an operational snapshot. Each batch retains the original DMV's population.
use super::{queues::QueueSample, storage::OperationalRows};
use crate::{
    catalog::database_properties::DatabasePropertiesObservation,
    cleanup::capture::CleanupRow,
    request_work::compiler::GatewaySample,
    resources::{
        instance::MssqlInstanceResourceObservation, log_rates::ConfiguredLogRateLimits,
        pool::MssqlPoolCurrentAuthority, processor::Topology,
    },
};
use culprit_model::{ErrorCode, StateSourceCoverage, native_counters::NativeCounterSet, resources::FileIoCounters};
use culprit_protocol::NativeReadContext;

pub enum OperationalPopulation {
    Storage(Box<OperationalRows>),
    Files(Vec<FileIoCounters>),
    Counters(Vec<NativeCounterSet>),
    Queue(QueueSample),
    Cleanup(Box<CleanupRow>),
    Topology(Box<Topology>),
    Gateways(Vec<GatewaySample>),
    InstanceResources(Box<MssqlInstanceResourceObservation>),
    DatabaseProperties(Box<DatabasePropertiesObservation>),
    ConfiguredLogRates(Box<ConfiguredLogRateLimits>),
}
impl OperationalPopulation {
    pub fn record_count(&self) -> usize {
        match self {
            Self::Storage(rows) => rows.row_count(),
            Self::Files(rows) => rows.len(),
            Self::Counters(rows) => rows.len(),
            Self::Gateways(rows) => rows.len(),
            Self::Topology(row) => row.record_count(),
            Self::Queue(_)
            | Self::Cleanup(_)
            | Self::InstanceResources(_)
            | Self::DatabaseProperties(_)
            | Self::ConfiguredLogRates(_) => 1,
        }
    }
}
pub struct OperationalBatch {
    pub source: &'static str,
    pub population: OperationalPopulation,
    pub complete_scope: bool,
    pub error_code: Option<ErrorCode>,
}
impl OperationalBatch {
    pub fn new(source: &'static str, population: OperationalPopulation, complete_scope: bool) -> Self {
        Self { source, population, complete_scope, error_code: None }
    }
}
pub struct OperationalFrame {
    pub context: NativeReadContext,
    pub pool: Option<MssqlPoolCurrentAuthority>,
    pub batches: Vec<OperationalBatch>,
    pub sources: Vec<StateSourceCoverage>,
}
