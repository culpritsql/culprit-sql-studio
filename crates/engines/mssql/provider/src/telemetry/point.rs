//! Native DMV families selected by an operational capture.
use super::cleanup::CleanupFamily;
use crate::{
    operations::native,
    read::{NativeRead, ReadError},
};
use culprit_model::{Result, Source};
use culprit_mssql_knowledge::{
    operations::{
        current::{OperationalBatch, OperationalPopulation as Population},
        queues::QueueKind,
    },
    resources::processor::MAX_MSSQL_PROCESSOR_OBSERVATIONS,
};
use culprit_protocol::CollectionStop;

#[derive(Clone, Copy)]
pub(super) enum Family {
    Operation(native::Kind),
    FileIo,
    PerformanceCounters,
    Queue(QueueKind),
    Cleanup(CleanupFamily),
    ProcessorTopology,
    CompilationGateways,
    MemoryClerks,
    TempdbMetadataMemory,
    InstanceResources,
    Schedulers,
}
pub(super) enum Availability {
    Available,
    MissingMetadata,
    NotApplicable,
}
pub(super) fn families() -> Vec<Family> {
    native::Kind::SCAN
        .into_iter()
        .filter(|kind| *kind != native::Kind::Temp)
        .map(Family::Operation)
        .chain([Family::FileIo])
        .chain(crate::queues::KINDS.into_iter().map(Family::Queue))
        .chain([CleanupFamily::Tempdb, CleanupFamily::Horizon, CleanupFamily::Persistent].map(Family::Cleanup))
        .collect()
}

pub(super) fn shared_families() -> Vec<Family> {
    vec![
        Family::Operation(native::Kind::Temp),
        Family::Operation(native::Kind::TempLog),
        Family::MemoryClerks,
        Family::TempdbMetadataMemory,
        Family::InstanceResources,
        Family::Schedulers,
        Family::PerformanceCounters,
        Family::ProcessorTopology,
        Family::CompilationGateways,
    ]
}
impl Family {
    pub fn source(self) -> &'static Source {
        use crate::sources;
        match self {
            Self::Operation(kind) => kind.source(),
            Self::FileIo => &sources::FILE_LATENCY,
            Self::PerformanceCounters => &sources::PERFORMANCE_COUNTERS,
            Self::Queue(kind) => crate::queues::source(kind),
            Self::Cleanup(family) => family.source(),
            Self::ProcessorTopology => &sources::PROCESSOR_TOPOLOGY,
            Self::CompilationGateways => &sources::COMPILATION_GATEWAYS,
            Self::MemoryClerks => &sources::MEMORY_CLERKS,
            Self::TempdbMetadataMemory => &sources::TEMPDB_METADATA_MEMORY,
            Self::InstanceResources => &sources::INSTANCE_RESOURCES,
            Self::Schedulers => &sources::SCHEDULERS,
        }
    }
    pub fn requires_metadata(self) -> bool {
        matches!(self, Self::Operation(native::Kind::Sequences))
    }
    pub fn availability(self, metadata_visible: bool) -> Availability {
        if self.requires_metadata() && !metadata_visible {
            return Availability::MissingMetadata;
        }
        match self {
            // This capture profile is Azure SQL primary-only; it has no msdb suspect-page source.
            Self::Operation(native::Kind::SuspectPages) => Availability::NotApplicable,
            _ => Availability::Available,
        }
    }
    pub async fn read<R: NativeRead>(
        self,
        reader: &mut R,
        limit: usize,
        owner: Option<&super::subject::Identity>,
    ) -> Result<Option<OperationalBatch>> {
        let source = self.source().name;
        let complete = |population| Some(OperationalBatch::new(source, population, true));
        let population = match self {
            Self::InstanceResources => {
                if limit == 0 {
                    return Err(CollectionStop::RowLimit.error());
                }
                let point = crate::resources::read_instance_pressure(reader)
                    .await
                    .map_err(ReadError::into_error)?
                    .observation()?;
                let complete = point.has_complete_population();
                return Ok(Some(OperationalBatch::new(
                    source,
                    Population::InstanceResources(Box::new(point)),
                    complete,
                )));
            }
            Self::MemoryClerks => Population::Counters(crate::memory_clerks::read(reader, limit).await?),
            Self::Schedulers => Population::Counters(crate::schedulers::read(reader, limit).await?),
            Self::TempdbMetadataMemory => {
                let Some(super::subject::Identity::Instance(owner)) = owner else { return Ok(None) };
                let Some(read) = crate::tempdb_metadata_memory::read(reader, owner, limit).await? else {
                    return Ok(None);
                };
                return Ok(Some(OperationalBatch {
                    source,
                    population: Population::Counters(read.counters),
                    complete_scope: read.complete_scope,
                    error_code: read.error_code,
                }));
            }
            Self::ProcessorTopology => {
                let cpu = matches!(owner, Some(super::subject::Identity::Instance(_)));
                if limit < if cpu { MAX_MSSQL_PROCESSOR_OBSERVATIONS as usize } else { 3 } {
                    return Err(CollectionStop::RowLimit.error());
                }
                Population::Topology(Box::new(crate::processors::read(reader, cpu).await?))
            }
            Self::CompilationGateways => Population::Gateways(
                crate::compiler_gateways::read(reader, limit)
                    .await?
                    .iter()
                    .map(|gateway| gateway.sample())
                    .collect::<Result<_>>()?,
            ),
            Self::Cleanup(family) => {
                let Some(row) = family.read(reader).await? else { return Ok(None) };
                let complete = row.complete_scope(true);
                return Ok(Some(OperationalBatch::new(source, Population::Cleanup(Box::new(row)), complete)));
            }
            Self::Operation(kind) => Population::Storage(Box::new(native::read(reader, kind, limit).await?)),
            Self::FileIo => {
                Population::Files(crate::storage_io::read(reader, crate::storage_io::Selection::Database, limit).await?)
            }
            Self::PerformanceCounters => {
                let Some(super::subject::Identity::Instance(owner)) = owner else { return Ok(None) };
                return Ok(Some(performance_batch(crate::performance::read_for_instance(reader, limit, owner).await?)));
            }
            Self::Queue(kind) => {
                let sample = crate::queues::read(reader, kind).await?;
                let complete = sample.attribution_complete();
                return Ok(Some(OperationalBatch::new(source, Population::Queue(sample), complete)));
            }
        };
        Ok(complete(population))
    }
}
pub(super) fn performance_batch(
    read: culprit_mssql_knowledge::resources::performance::PerformanceRead,
) -> OperationalBatch {
    let complete = read.resource_governor_complete;
    OperationalBatch::new(
        crate::sources::PERFORMANCE_COUNTERS.name,
        Population::Counters(read.into_counter_sets().collect()),
        complete,
    )
}

#[cfg(test)]
mod coverage_tests {
    use super::*;
    #[test]
    fn unselected_operational_families_never_collect_suspect_page_history() {
        let local =
            families().into_iter().find(|family| family.source().name == crate::sources::SUSPECT_PAGES.name).unwrap();
        assert!(matches!(local.availability(true), Availability::NotApplicable));
        assert!(shared_families().iter().all(|family| family.source().name != crate::sources::SUSPECT_PAGES.name));
    }
}
