//! Selected processor populations are confirmed against the original process epoch.
use crate::instance;
use crate::reads::DeclaredRecipe;
use crate::resources::numa_nodes::{MssqlNumaNodeKind, NumaNodeRead};
use crate::resources::processor::{
    MAX_MSSQL_PROCESSOR_OBSERVATIONS, MSSQL_CPU_HISTORY_SOURCE, MSSQL_CPU_POOLS_SOURCE, PROCESSOR_TOPOLOGY_SOURCE,
};
use crate::resources::processor_capture::{ProcessorFrame, ProcessorPopulation, ProcessorRead};
use crate::row::invalid_data;
use crate::session::{FrozenRequest, Opening, SqlServerSession, clock as native_clock, source_failure};
use culprit_model::{
    Error, ErrorCode, ObservationBounds, Result, SharedResourceIdentity, SharedResourceKind, StateSourceCoverage,
};
use culprit_protocol::{CollectionStop, CollectionSubject, NativeReadContext, SourcePartition};
struct OriginalProcess {
    owner: instance::Context,
    generation: u64,
    until: String,
}
pub struct Capture {
    point: ProcessorRead,
    resource: SharedResourceIdentity,
    max_rows: usize,
    observed: Option<OriginalProcess>,
}

impl FrozenRequest for ProcessorRead {
    type Capture = Capture;
    fn capture(self, Opening { subject, budget, .. }: Opening) -> Result<Capture> {
        let CollectionSubject::Shared { resource } = subject else { return Err(invalid_data()) };
        if resource.engine != crate::ID || resource.kind != SharedResourceKind::Instance {
            return Err(invalid_data());
        }
        Ok(Capture { point: self, resource, max_rows: budget.max_snapshot_rows as usize, observed: None })
    }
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
    /// What a login needs for this one source.
    fn rights(self) -> &'static [culprit_model::error::DeclaredRight] {
        match self {
            Self::Topology | Self::Pools | Self::History => super::ProcessCpu::RECIPE.rights.named,
            Self::Nodes(_) => crate::resources::reads::numa_nodes::NumaNodes::RECIPE.rights.named,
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
    async fn read<R: SqlServerSession>(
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
                return crate::resources::reads::processors::read(reader, true)
                    .await
                    .map(Box::new)
                    .map(ProcessorPopulation::Topology);
            }
            Self::Pools => crate::resources::reads::processors::read_cpu_pools(reader, owner, limit).await?,
            Self::History => crate::resources::reads::processors::read_cpu_history(reader, owner, limit).await?,
            Self::Nodes(kind) => crate::resources::reads::numa_nodes::read(reader, kind, limit).await?,
        };
        Ok(ProcessorPopulation::Counters { source: self.source(), rows })
    }
}
#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = ProcessorFrame;
    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<ProcessorFrame> {
        self.observed = None;
        let (owner, _) = instance::read(io).await?;
        if owner.identity != self.resource {
            return Err(CollectionStop::SourceChanged.error());
        }
        if self.point == ProcessorRead::ProcessCpu && !crate::platform::BOXED_EDITIONS.contains(&owner.engine_edition())
        {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
        }
        let generation = io
            .connection_generation()
            .filter(|value| *value > 0)
            .ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        let (from, _) = native_clock(io).await?;
        let mut sources = Vec::new();
        let mut populations = Vec::new();
        let mut remaining = self.max_rows;
        for family in Family::for_point(self.point) {
            if remaining == 0 {
                return Err(CollectionStop::RowLimit.error());
            }
            let source = family.source().to_owned();
            let coverage = match family.read(io, &owner, remaining).await {
                Ok(population) => {
                    let count = population.record_count();
                    remaining = remaining.checked_sub(count).ok_or_else(|| CollectionStop::RowLimit.error())?;
                    populations.push(population);
                    StateSourceCoverage::observed(source, crate::row::narrow::<u32>(count)?, true)
                }
                Err(error) => source_failure(source, error, family.rights())?,
            };
            sources.push(coverage);
        }
        let (until, _) = native_clock(io).await?;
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
    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        let original = self.observed.as_ref().ok_or_else(invalid_data)?;
        let (after, at) = instance::read(io).await?;
        Ok(after == original.owner
            && io.connection_generation() == Some(original.generation)
            && ObservationBounds::new(&original.until, &at).is_some())
    }
}
