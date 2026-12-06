//! Selected CPU and NUMA readers retain and recheck the native process, clock and physical connection.
use super::native_clock;
use crate::{
    SourceReadMetrics,
    conn::Pool,
    instance,
    read::{NativeRead, ReadSession, invalid_data, source_failure},
};
use culprit_model::{
    Error, ErrorCode, ObservationBounds, Result, SharedResourceIdentity, SharedResourceKind, StateSourceCoverage,
};
use culprit_mssql_knowledge::resources::{
    numa_nodes::MssqlNumaNodeKind,
    processor::{
        MAX_MSSQL_PROCESSOR_OBSERVATIONS, MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, PROCESSOR_TOPOLOGY_SOURCE,
    },
    processor_capture::{ProcessorFrame, ProcessorPopulation, ProcessorRead},
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, CollectionSubject, NativeReadContext, SourcePartition, SourceShutdown,
};
use culprit_read::NativeFrozenCapture;
use std::sync::Arc;

pub type ProcessorCapture = Box<dyn NativeFrozenCapture<Frame = ProcessorFrame, Work = SourceReadMetrics>>;

pub(crate) fn open(
    pool: Arc<Pool>,
    point: ProcessorRead,
    subject: &CollectionSubject,
    budget: &CollectionBudget,
) -> Result<ProcessorCapture> {
    let budget = point.budget(budget);
    from_reader(ReadSession::collection(pool, budget.clone())?, point, subject, budget)
}
pub(super) fn from_reader<R: NativeRead + 'static>(
    io: R,
    point: ProcessorRead,
    subject: &CollectionSubject,
    budget: CollectionBudget,
) -> Result<ProcessorCapture> {
    let CollectionSubject::Shared { resource } = subject else { return Err(invalid_data()) };
    if resource.engine != culprit_mssql_knowledge::ID || resource.kind != SharedResourceKind::Instance {
        return Err(invalid_data());
    }
    Ok(Box::new(ProcessorReader {
        io,
        point,
        resource: resource.clone(),
        max_rows: budget.max_snapshot_rows as usize,
        observed: None,
    }))
}
struct OriginalProcess {
    owner: instance::Context,
    generation: u64,
    until: String,
}
struct ProcessorReader<R> {
    io: R,
    point: ProcessorRead,
    resource: SharedResourceIdentity,
    max_rows: usize,
    observed: Option<OriginalProcess>,
}

#[derive(Clone, Copy)]
enum Family {
    Topology,
    Pools,
    History,
    Nodes(MssqlNumaNodeKind),
}
impl Family {
    fn for_point(point: ProcessorRead) -> &'static [Self] {
        match point {
            ProcessorRead::ProcessCpu => &[Self::Topology, Self::Pools, Self::History],
            ProcessorRead::NumaNodes => &[Self::Nodes(MssqlNumaNodeKind::Cpu), Self::Nodes(MssqlNumaNodeKind::Memory)],
        }
    }
    fn source(self) -> &'static str {
        match self {
            Self::Topology => PROCESSOR_TOPOLOGY_SOURCE,
            Self::Pools => MSSQL_CPU_POOLS_SOURCE,
            Self::History => MSSQL_CPU_HISTORY_SOURCE,
            Self::Nodes(kind) => kind.source(),
        }
    }
    async fn read<R: NativeRead>(
        self,
        reader: &mut R,
        owner: &instance::Context,
        limit: usize,
    ) -> Result<ProcessorPopulation> {
        let rows = match self {
            Self::Topology => {
                if limit < MAX_MSSQL_PROCESSOR_OBSERVATIONS as usize {
                    return Err(CollectionStop::RowLimit.error());
                }
                return crate::processors::read(reader, true).await.map(Box::new).map(ProcessorPopulation::Topology);
            }
            Self::Pools => crate::processors::read_cpu_pools(reader, owner, limit).await?,
            Self::History => crate::processors::read_cpu_history(reader, owner, limit).await?,
            Self::Nodes(kind) => crate::numa_nodes::read(reader, kind, limit).await?,
        };
        Ok(ProcessorPopulation::Counters { source: self.source(), rows })
    }
}
#[async_trait::async_trait]
impl<R: NativeRead> NativeFrozenCapture for ProcessorReader<R> {
    type Frame = ProcessorFrame;
    type Work = SourceReadMetrics;
    async fn observe(&mut self) -> Result<ProcessorFrame> {
        let (owner, _) = instance::read(&mut self.io).await?;
        if owner.identity != self.resource {
            return Err(CollectionStop::SourceChanged.error());
        }
        if self.point == ProcessorRead::ProcessCpu && !matches!(owner.engine_edition(), 2..=4) {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
        }
        let generation = self
            .io
            .connection_generation()
            .filter(|value| *value > 0)
            .ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        let (from, _) = native_clock::clock(&mut self.io).await?;
        let mut sources = Vec::new();
        let mut populations = Vec::new();
        let mut remaining = self.max_rows;
        for family in Family::for_point(self.point) {
            if remaining == 0 {
                return Err(CollectionStop::RowLimit.error());
            }
            let source = family.source().to_owned();
            let coverage = match family.read(&mut self.io, &owner, remaining).await {
                Ok(population) => {
                    let count = population.record_count();
                    remaining = remaining.checked_sub(count).ok_or_else(|| CollectionStop::RowLimit.error())?;
                    populations.push(population);
                    StateSourceCoverage::observed(source, u32::try_from(count).map_err(|_| invalid_data())?, true)
                }
                Err(error) => source_failure(source, error)?,
            };
            sources.push(coverage);
        }
        let (until, _) = native_clock::clock(&mut self.io).await?;
        let context = NativeReadContext {
            target: culprit_protocol::CollectionTarget::Shared(owner.identity.clone()),
            partition: SourcePartition::InstanceLocal {
                member: Some(owner.identity.clone()),
                epoch: Some(owner.capture_epoch()?),
            },
            observed_from: from,
            observed_until: until.clone(),
            database_writable: None,
        };
        self.observed = Some(OriginalProcess { owner, generation, until });
        Ok(ProcessorFrame { context, sources, populations })
    }
    async fn verify(&mut self) -> Result<bool> {
        let original = self.observed.as_ref().ok_or_else(invalid_data)?;
        let (after, at) = instance::read(&mut self.io).await?;
        Ok(after == original.owner
            && self.io.connection_generation() == Some(original.generation)
            && ObservationBounds::new(&original.until, &at).is_some())
    }
    fn query_count(&self) -> u32 {
        self.io.queries()
    }
    fn read_metrics(&self) -> Option<SourceReadMetrics> {
        self.io.source_metrics()
    }
    async fn close(&mut self) -> SourceShutdown {
        self.io.close().await
    }
}

#[cfg(test)]
pub(super) mod fixtures {
    use super::*;
    use crate::resources::test_support::{FakeRead, traced::ReadTrace};
    use culprit_core::{
        facts::mssql::{bind_processor_capture, bind_reader_work},
        read_adapter::{BoundFrozenReader, FrozenSource},
        telemetry::CollectionRequest,
    };

    pub(in crate::telemetry) type Bound = FrozenSource<BoundFrozenReader<ProcessorFrame, SourceReadMetrics>>;
    pub(in crate::telemetry) fn capture(
        io: FakeRead,
        point: ProcessorRead,
        request: &CollectionRequest,
    ) -> Result<(Bound, Arc<ReadTrace>)> {
        let budget = point.budget(&request.budget);
        let limit = ReadSession::budget_after_setup(budget.clone())?.max_queries;
        let (io, trace) = io.with_query_limit(limit).traced();
        let native = from_reader(io, point, &request.subject, budget)?;
        Ok((bind_processor_capture(native, point, request, bind_reader_work)?, trace))
    }
}
