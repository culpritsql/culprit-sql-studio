//! Validate source-native counter payloads before Core binds the row to its original read.

use super::numa_nodes::{MssqlNumaNodeKind, MssqlNumaNodePoint, NumaNodeRead, numa_node_candidate};
use super::performance::{database_performance_candidate, resource_governor_candidate};
use super::processor::{
    MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MssqlCpuHistoryPoint, MssqlCpuPoolPoint, MssqlProcessCpuPoint,
    PROCESSOR_TOPOLOGY_SOURCE, cpu_history_candidate, cpu_pool_candidate, process_cpu_candidate,
};
use culprit_model::native_counters::NativeCounterSet;
use culprit_protocol::ObservedSample;

/// Each native claim must be authorized by its own source. A malformed native row
/// cannot fall through to a portable counter merely because one label is missing.
pub enum CounterReadBinding<'a> {
    CpuPool(MssqlCpuPoolPoint<'a>),
    CpuHistory(MssqlCpuHistoryPoint<'a>),
    NumaNode,
    DatabasePerformance,
    ResourceGovernor,
    ProcessCpu(MssqlProcessCpuPoint<'a>),
    Portable,
}

impl<'a> CounterReadBinding<'a> {
    pub fn from_observation(sample: &'a NativeCounterSet, observed: &ObservedSample<'_>) -> Option<Self> {
        if observed.scope != sample.scope || sample.key().ok()? != observed.key {
            return None;
        }
        let binding = Self::from_source(sample, observed.source)?;
        match binding {
            Self::CpuPool(_) | Self::CpuHistory(_) | Self::NumaNode | Self::ProcessCpu(_)
                if !observed.is_plain_at(sample.scope) =>
            {
                None
            }
            _ => Some(binding),
        }
    }

    pub(crate) fn from_source(sample: &'a NativeCounterSet, source: &str) -> Option<Self> {
        let pool = source == MSSQL_CPU_POOLS_SOURCE || cpu_pool_candidate(sample);
        let history = source == MSSQL_CPU_HISTORY_SOURCE || cpu_history_candidate(sample);
        let process = source == PROCESSOR_TOPOLOGY_SOURCE || process_cpu_candidate(sample);
        let node =
            MssqlNumaNodeKind::ALL.into_iter().any(|kind| source == kind.source()) || numa_node_candidate(sample);
        let database = database_performance_candidate(sample);
        let governor = resource_governor_candidate(sample);

        let performance = database || governor;
        // A performance row can include a Governor request. Other native
        // populations cannot share one original.
        let claims = [pool, history, process, node, performance];
        if claims.into_iter().filter(|claimed| *claimed).count() > 1 {
            return None;
        }
        if pool {
            let point = MssqlCpuPoolPoint::from_sample(sample).ok()?;
            return (source == MSSQL_CPU_POOLS_SOURCE).then_some(Self::CpuPool(point));
        }
        if history {
            let point = MssqlCpuHistoryPoint::from_sample(sample).ok()?;
            return (source == MSSQL_CPU_HISTORY_SOURCE).then_some(Self::CpuHistory(point));
        }
        if process {
            let point = MssqlProcessCpuPoint::from_sample(sample).ok()?;
            return (source == PROCESSOR_TOPOLOGY_SOURCE).then_some(Self::ProcessCpu(point));
        }
        if node {
            let point = MssqlNumaNodePoint::from_sample(sample).ok()?;
            return (sample.is_valid() && source == point.kind().source()).then_some(Self::NumaNode);
        }
        if performance {
            super::performance::PROFILE.validate(sample).ok()?;
            let family = if database { Self::DatabasePerformance } else { Self::ResourceGovernor };
            return (source == crate::read_sources::resources::PERFORMANCE_COUNTERS.id).then_some(family);
        }
        sample.is_valid().then_some(Self::Portable)
    }
}
