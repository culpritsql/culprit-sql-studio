//! Two explicitly selected native populations sampled on one held SQL Server process.

use super::{
    numa_nodes::{MSSQL_NUMA_NODES_SOURCE, MssqlNumaNodeKind},
    processor::{
        MAX_MSSQL_CPU_OBSERVATIONS, MAX_MSSQL_CPU_POOLS, MAX_MSSQL_PROCESSOR_OBSERVATIONS, MSSQL_CPU_HISTORY_SOURCE,
        MSSQL_CPU_POOLS_SOURCE, MSSQL_CPU_PROFILE_SOURCE, PROCESSOR_TOPOLOGY_SOURCE, Topology,
    },
};
use crate::dataset::MssqlDataset;
use crate::resources::numa_nodes::NumaNodeRead;
use culprit_model::{SharedResourceKind, StateSourceCoverage, native_counters::NativeCounterSet, valid_digest};
use culprit_protocol::{
    CollectionBudget, CollectionTarget, DatasetFields, NativeReadContext, SourcePartition, StateSnapshotDescription,
    own_datasets::ReadHeader, own_rows::RowSource, saved_report::SavedRead, source_observation::CollectionSource,
};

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
    /// Only a process sample is tied to a process generation. A NUMA point must identify its native node read.
    pub fn accepts_row(
        self,
        row: &super::processor::CpuProfileRow<'_>,
        context: impl FnOnce() -> culprit_model::Result<NativeReadContext>,
    ) -> bool {
        match self {
            Self::ProcessCpu => context().is_ok_and(|context| row.fits(&context)),
            Self::NumaNodes => row.is_numa_node(),
        }
    }

    /// The native source, stream and process identity are one claim. The
    /// host separately authenticates the envelope before replaying a read.
    pub fn matches_snapshot<D: From<MssqlDataset> + PartialEq>(
        self,
        source: &impl CollectionSource,
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
    ) -> bool {
        self.is_read(source.source_name(), source.target_partition(), snapshot)
    }

    fn is_read<D: From<MssqlDataset> + PartialEq>(
        self,
        source: &str,
        (target, partition): (&CollectionTarget, &SourcePartition),
        snapshot: &StateSnapshotDescription<DatasetFields<D>>,
    ) -> bool {
        source == self.source()
            && snapshot.dataset == DatasetFields::Native(self.dataset().into())
            && snapshot.is_valid()
            && self.accepts_population(target, partition, &snapshot.sources)
    }

    /// The same for a capture that its host lends.
    pub(crate) fn matches_lent<Fact>(self, read: &SavedRead<'_, Fact, MssqlDataset>) -> bool {
        let NativeReadContext { target, partition, .. } = &read.context;
        self.fits_scope(read.scope.is_none()) && self.is_read(read.source, (target, partition), &read.header())
    }

    /// A read of the memory nodes records nothing else about itself.
    fn fits_scope(self, is_bare: bool) -> bool {
        self == Self::ProcessCpu || is_bare
    }

    /// Whether a capture is this read.
    pub fn matches_source<Row>(
        self,
        source: &impl RowSource<Row, NativeDataset: From<MssqlDataset> + PartialEq>,
    ) -> bool {
        self.fits(source, ReadHeader { snapshot: source.operational_header(), is_bare: source.is_bare() })
    }

    pub(crate) fn fits<D: From<MssqlDataset> + PartialEq>(
        self,
        source: &impl CollectionSource,
        read: ReadHeader<'_, D>,
    ) -> bool {
        self.fits_scope(read.is_bare) && read.snapshot.is_some_and(|snapshot| self.matches_snapshot(source, snapshot))
    }

    pub fn source(self) -> &'static str {
        match self {
            Self::ProcessCpu => MSSQL_CPU_PROFILE_SOURCE,
            Self::NumaNodes => MSSQL_NUMA_NODES_SOURCE,
        }
    }
    /// The host checks snapshot framing, record totals and clocks. Both reads belong to one
    /// SQL Server instance. Process samples additionally carry the process epoch as a digest.
    pub fn accepts_population(
        self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        sources: &[StateSourceCoverage],
    ) -> bool {
        let (
            CollectionTarget::Shared(owner),
            SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch) },
        ) = (target, partition)
        else {
            return false;
        };
        if owner != member
            || owner.engine != crate::ID
            || owner.kind != SharedResourceKind::Instance
            || !partition.is_valid_for(target)
        {
            return false;
        }
        match self {
            Self::ProcessCpu => {
                let populations = [
                    (PROCESSOR_TOPOLOGY_SOURCE, MAX_MSSQL_PROCESSOR_OBSERVATIONS),
                    (MSSQL_CPU_POOLS_SOURCE, MAX_MSSQL_CPU_POOLS),
                    (MSSQL_CPU_HISTORY_SOURCE, 1),
                ];
                valid_digest(epoch)
                    && sources.len() == populations.len()
                    && populations.into_iter().all(|(name, limit)| {
                        sources.iter().any(|source| source.source == name && source.records <= limit)
                    })
            }
            Self::NumaNodes => {
                sources.len() == MssqlNumaNodeKind::ALL.len()
                    && MssqlNumaNodeKind::ALL
                        .into_iter()
                        .all(|kind| sources.iter().any(|source| source.source == kind.source()))
            }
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

#[cfg(test)]
mod tests {
    use super::{
        CollectionTarget, MAX_MSSQL_CPU_POOLS, MAX_MSSQL_PROCESSOR_OBSERVATIONS, MSSQL_CPU_HISTORY_SOURCE,
        MSSQL_CPU_POOLS_SOURCE, MssqlNumaNodeKind, PROCESSOR_TOPOLOGY_SOURCE, ProcessorRead, SharedResourceKind,
        SourcePartition, StateSourceCoverage, Topology,
    };
    use crate::resources::numa_nodes::NumaNodeRead;
    use culprit_model::{NativeIdentity, SharedResourceIdentity, plan::digest};

    #[test]
    fn topology_emits_only_the_descriptor_bound_gauges_accepted_on_replay() {
        let topology = Topology::new(16, 8, 2, None).unwrap();
        for mut sample in topology.gauges() {
            assert!(Topology::accepts_gauge(PROCESSOR_TOPOLOGY_SOURCE, &sample.key, &sample));
            assert!(!Topology::accepts_gauge(MSSQL_CPU_HISTORY_SOURCE, &sample.key, &sample));
            assert!(!Topology::accepts_gauge(PROCESSOR_TOPOLOGY_SOURCE, "unknown", &sample));
            sample.native_object = "sys.foreign".into();
            assert!(!Topology::accepts_gauge(PROCESSOR_TOPOLOGY_SOURCE, &sample.key, &sample));
        }
    }

    #[test]
    fn a_snapshot_of_the_processor_needs_its_own_source_and_dataset() {
        use crate::{
            dataset::MssqlDataset,
            test_support::{origin::Origin, process_cpu::original},
        };
        use culprit_protocol::{DatasetFields, StateSnapshotDescription};
        let source = |source| Origin { source, context: original().0 };
        let snapshot = |dataset, from: &str| StateSnapshotDescription {
            dataset: DatasetFields::Native(dataset),
            observed_from: from.into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 3,
            sources: [PROCESSOR_TOPOLOGY_SOURCE, MSSQL_CPU_POOLS_SOURCE, MSSQL_CPU_HISTORY_SOURCE]
                .map(|source| StateSourceCoverage::collected(source.into(), 1))
                .into(),
        };
        let read = ProcessorRead::ProcessCpu;
        let own = snapshot(MssqlDataset::ProcessCpu, "2020-01-01T11:59:59Z");
        assert!(read.matches_snapshot(&source(read.source()), &own));
        assert!(!read.matches_snapshot(&source("another source"), &own));
        assert!(!ProcessorRead::NumaNodes.matches_snapshot(&source(ProcessorRead::NumaNodes.source()), &own));
        let from = "2020-01-01T11:59:59Z";
        assert!(!read.matches_snapshot(&source(read.source()), &snapshot(MssqlDataset::NumaNodes, from)));
        let backwards = snapshot(MssqlDataset::ProcessCpu, "2020-01-01T12:00:02Z");
        assert!(!read.matches_snapshot(&source(read.source()), &backwards));
    }

    #[test]
    fn cpu_and_numa_reads_require_their_own_populations_and_local_generation() {
        let member = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("machine"),
            native: NativeIdentity::new("instance"),
        };
        let target = CollectionTarget::Shared(member.clone());
        let partition = |epoch| SourcePartition::InstanceLocal { member: Some(member.clone()), epoch };
        let qualified = partition(Some(digest(b"original")));
        let mut cpu = [
            StateSourceCoverage::collected(PROCESSOR_TOPOLOGY_SOURCE.into(), MAX_MSSQL_PROCESSOR_OBSERVATIONS),
            StateSourceCoverage::collected(MSSQL_CPU_POOLS_SOURCE.into(), MAX_MSSQL_CPU_POOLS),
            StateSourceCoverage::collected(MSSQL_CPU_HISTORY_SOURCE.into(), 1),
        ];
        let numa = MssqlNumaNodeKind::ALL.map(|kind| StateSourceCoverage::collected(kind.source().into(), 1));
        for (read, own, foreign) in [
            (ProcessorRead::ProcessCpu, cpu.as_slice(), numa.as_slice()),
            (ProcessorRead::NumaNodes, numa.as_slice(), cpu.as_slice()),
        ] {
            assert!(read.accepts_population(&target, &qualified, own));
            assert!(!read.accepts_population(&target, &qualified, foreign));
            assert!(!read.accepts_population(&target, &partition(None), own));
            let mut duplicate = own.to_vec();
            duplicate[1] = duplicate[0].clone();
            assert!(!read.accepts_population(&target, &qualified, &duplicate));
        }
        assert!(!ProcessorRead::ProcessCpu.accepts_population(&target, &partition(Some("opaque".into())), &cpu));
        cpu[1].records += 1;
        assert!(!ProcessorRead::ProcessCpu.accepts_population(&target, &qualified, &cpu));
    }
}
