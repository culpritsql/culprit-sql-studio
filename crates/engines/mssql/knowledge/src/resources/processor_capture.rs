//! Two explicitly selected native populations sampled on one held SQL Server process.
use super::{
    numa_nodes::MSSQL_NUMA_NODES_SOURCE,
    processor::{MAX_MSSQL_CPU_OBSERVATIONS, MSSQL_CPU_PROFILE_SOURCE, Topology},
};
use crate::dataset::MssqlDataset;
use culprit_model::{StateSourceCoverage, native_counters::NativeCounterSet};
use culprit_protocol::{CollectionBudget, NativeReadContext};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProcessorRead {
    ProcessCpu,
    NumaNodes,
}
impl ProcessorRead {
    pub fn dataset(self) -> MssqlDataset {
        match self {
            Self::ProcessCpu => MssqlDataset::ProcessCpu,
            Self::NumaNodes => MssqlDataset::NumaNodes,
        }
    }
    pub fn source(self) -> &'static str {
        match self {
            Self::ProcessCpu => MSSQL_CPU_PROFILE_SOURCE,
            Self::NumaNodes => MSSQL_NUMA_NODES_SOURCE,
        }
    }
    pub fn budget(self, caller: &CollectionBudget) -> CollectionBudget {
        // Original and final instance, both clocks, family queries and the single owned session setup.
        let (queries, rows, page_bytes, total_bytes) = match self {
            Self::ProcessCpu => (10, MAX_MSSQL_CPU_OBSERVATIONS, 64 * 1024, 256 * 1024),
            Self::NumaNodes => (11, 500, 256 * 1024, 4 * 1024 * 1024),
        };
        caller.intersection(&CollectionBudget {
            max_queries: queries,
            max_snapshot_rows: rows,
            page_rows: rows,
            page_bytes,
            total_bytes,
            statement_timeout_ms: 1000,
            total_timeout_ms: 5000,
            ..CollectionBudget::upper_limits()
        })
    }
}
pub enum ProcessorPopulation {
    Topology(Box<Topology>),
    Counters { source: &'static str, rows: Vec<NativeCounterSet> },
}
impl ProcessorPopulation {
    pub fn record_count(&self) -> usize {
        match self {
            Self::Topology(topology) => topology.record_count(),
            Self::Counters { rows, .. } => rows.len(),
        }
    }
}
pub struct ProcessorFrame {
    pub context: NativeReadContext,
    pub sources: Vec<StateSourceCoverage>,
    pub populations: Vec<ProcessorPopulation>,
}
