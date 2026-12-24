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
    InstancePerformance,
    ProcessCpu(MssqlProcessCpuPoint<'a>),
    Portable,
}

pub fn claims_mssql_counter_set(sample: &NativeCounterSet, source: &str) -> bool {
    let mssql_source = source == MSSQL_CPU_POOLS_SOURCE
        || source == MSSQL_CPU_HISTORY_SOURCE
        || source == PROCESSOR_TOPOLOGY_SOURCE
        || MssqlNumaNodeKind::ALL.into_iter().any(|kind| source == kind.source())
        || source == crate::read_sources::resources::PERFORMANCE_COUNTERS.id
        || source == crate::read_sources::resources::MEMORY_CLERKS.id
        || source == crate::read_sources::resources::SCHEDULERS.id
        || source == crate::read_sources::resources::TEMPDB_METADATA_MEMORY.id
        || source == crate::read_sources::query_store::COMPILATION_GATEWAYS.id;
    let mssql_object = sample.identity.id.starts_with("sys.dm_")
        || sample.identity.qualifiers.get("native_object").is_some_and(|obj| obj.starts_with("sys.dm_"))
        || sample.counters.iter().any(|counter| {
            counter.native_object.starts_with("sys.dm_")
                || counter.native_object.starts_with("SQLServer:")
                || counter.native_object.starts_with("MSSQL$")
        });
    mssql_source
        || mssql_object
        || cpu_pool_candidate(sample)
        || cpu_history_candidate(sample)
        || process_cpu_candidate(sample)
        || numa_node_candidate(sample)
        || database_performance_candidate(sample)
        || resource_governor_candidate(sample)
        || super::performance::PROFILE.candidate(sample)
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

        let performance = source == crate::read_sources::resources::PERFORMANCE_COUNTERS.id
            || database
            || governor
            || super::performance::PROFILE.candidate(sample);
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
            if database || governor {
                super::performance::PROFILE.validate(sample).ok()?;
                let family = if database { Self::DatabasePerformance } else { Self::ResourceGovernor };
                return (source == crate::read_sources::resources::PERFORMANCE_COUNTERS.id).then_some(family);
            }
            return (sample.is_valid()
                && super::performance::PROFILE.matches(sample)
                && source == crate::read_sources::resources::PERFORMANCE_COUNTERS.id)
                .then_some(Self::InstancePerformance);
        }
        sample.is_valid().then_some(Self::Portable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        publication_references::DATABASE_PERFORMANCE_COUNTER_PROFILE,
        resources::performance::PERFORMANCE_COUNTER_PROFILE_PROPERTY, test_support::process_cpu::original,
    };
    use culprit_model::NativeIdentity;

    /// A counter of somebody else, with nothing in it that points to SQL Server.
    fn foreign() -> NativeCounterSet {
        let (_, mut sample) = original();
        sample.identity = NativeIdentity::new("orders");
        sample.properties.clear();
        for counter in &mut sample.counters {
            counter.native_object = "shop".into();
        }
        assert!(sample.is_valid());
        sample
    }

    #[test]
    fn a_counter_belongs_to_sql_server_by_its_read_or_by_one_label() {
        let mut sample = foreign();
        assert!(!claims_mssql_counter_set(&sample, "another source"));
        assert!(claims_mssql_counter_set(&sample, PROCESSOR_TOPOLOGY_SOURCE));
        sample
            .properties
            .insert(PERFORMANCE_COUNTER_PROFILE_PROPERTY.into(), DATABASE_PERFORMANCE_COUNTER_PROFILE.into());
        assert!(claims_mssql_counter_set(&sample, "another source"));
    }

    #[test]
    fn a_process_sample_and_its_source_are_taken_only_together() {
        let (_, process) = original();
        let bind = CounterReadBinding::from_source;
        assert!(matches!(bind(&process, PROCESSOR_TOPOLOGY_SOURCE), Some(CounterReadBinding::ProcessCpu(_))));
        assert!(bind(&process, "another source").is_none());
        let foreign = foreign();
        assert!(matches!(bind(&foreign, "another source"), Some(CounterReadBinding::Portable)));
        assert!(bind(&foreign, PROCESSOR_TOPOLOGY_SOURCE).is_none());
    }
}
