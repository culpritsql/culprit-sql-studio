//! Native DMV families selected by an operational capture.
use super::cleanup::CleanupFamily;
use crate::operations::current::{OperationalBatch, OperationalPopulation as Population};
use crate::operations::queues::QueueKind;
use crate::operations::reads as native;
use crate::resources::processor::MAX_MSSQL_PROCESSOR_OBSERVATIONS;
use crate::session::{ReadError, SqlServerSession};
use crate::{resources::reads as resources, subject::Identity};
use culprit_model::{Result, Source};
use culprit_protocol::CollectionStop;

#[derive(Clone, Copy)]
pub enum Family {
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
pub enum Availability {
    Available,
    MissingMetadata,
    NotApplicable,
}
pub fn families() -> Vec<Family> {
    native::Kind::SCAN
        .into_iter()
        .filter(|kind| *kind != native::Kind::Temp)
        .map(Family::Operation)
        .chain([Family::FileIo])
        .chain(native::queues::KINDS.into_iter().map(Family::Queue))
        .chain([CleanupFamily::Tempdb, CleanupFamily::Horizon, CleanupFamily::Persistent].map(Family::Cleanup))
        .collect()
}

pub fn shared_families() -> Vec<Family> {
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
            Self::Queue(kind) => native::queues::source(kind),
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
    pub async fn read<R: SqlServerSession>(
        self,
        reader: &mut R,
        limit: usize,
        owner: Option<&Identity>,
    ) -> Result<Option<OperationalBatch>> {
        let source = self.source().name;
        let complete = |population| Some(OperationalBatch::new(source, population, true));
        let population = match self {
            Self::InstanceResources => {
                if limit == 0 {
                    return Err(CollectionStop::RowLimit.error());
                }
                let point = resources::instance_admission::read_instance_pressure(reader)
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
            Self::MemoryClerks => Population::Counters(resources::memory_clerks::read(reader, limit).await?),
            Self::Schedulers => Population::Counters(resources::schedulers::read(reader, limit).await?),
            Self::TempdbMetadataMemory => {
                let Some(Identity::Instance(owner)) = owner else { return Ok(None) };
                let Some(read) = resources::tempdb_metadata_memory::read(reader, owner, limit).await? else {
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
                let cpu = matches!(owner, Some(Identity::Instance(_)));
                if limit < if cpu { MAX_MSSQL_PROCESSOR_OBSERVATIONS as usize } else { 3 } {
                    return Err(CollectionStop::RowLimit.error());
                }
                Population::Topology(Box::new(resources::processors::read(reader, cpu).await?))
            }
            Self::CompilationGateways => Population::Gateways(
                crate::request_work::compiler::reads::read(reader, limit)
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
            Self::FileIo => Population::Files(
                resources::storage_io::read(reader, resources::storage_io::Selection::Database, limit).await?,
            ),
            Self::PerformanceCounters => {
                let Some(Identity::Instance(owner)) = owner else { return Ok(None) };
                return Ok(Some(performance_batch(
                    resources::performance::read_for_instance(reader, limit, owner).await?,
                )));
            }
            Self::Queue(kind) => {
                let sample = native::queues::read(reader, kind).await?;
                let complete = sample.attribution_complete();
                return Ok(Some(OperationalBatch::new(source, Population::Queue(sample), complete)));
            }
        };
        Ok(complete(population))
    }
}
pub fn performance_batch(read: crate::resources::performance::PerformanceRead) -> OperationalBatch {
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
