//! Current-state export projections over shared native readers. Admission and framing belong to StateSource.
use super::cleanup::CleanupFamily;
use crate::{
    operations::native,
    read::{NativeRead, ReadError},
};
use culprit_core::{Result, Source, telemetry::*};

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
pub(super) enum ReadOutcome {
    Observed(Records),
    NotApplicable,
}
pub(super) struct Records {
    pub values: Vec<TelemetryRecord>,
    pub complete_scope: bool,
    pub error_code: Option<culprit_model::ErrorCode>,
}
impl Records {
    fn complete(values: Vec<TelemetryRecord>) -> Self {
        Self { values, complete_scope: true, error_code: None }
    }
}
pub(super) fn families(dataset: SnapshotDataset) -> Result<Vec<Family>> {
    if dataset != SnapshotDataset::Operational {
        return Err(crate::read::invalid_data());
    }
    Ok(native::Kind::SCAN
        .into_iter()
        .filter(|kind| *kind != native::Kind::Temp)
        .map(Family::Operation)
        .chain([Family::FileIo])
        .chain(crate::queues::KINDS.into_iter().map(Family::Queue))
        .chain([CleanupFamily::Tempdb, CleanupFamily::Horizon, CleanupFamily::Persistent].map(Family::Cleanup))
        .collect())
}

pub(super) fn shared_families(dataset: SnapshotDataset) -> Result<Vec<Family>> {
    if dataset != SnapshotDataset::Operational {
        return Err(crate::read::invalid_data());
    }
    Ok(vec![
        Family::Operation(native::Kind::Temp),
        Family::Operation(native::Kind::TempLog),
        Family::MemoryClerks,
        Family::TempdbMetadataMemory,
        Family::InstanceResources,
        Family::Schedulers,
        Family::PerformanceCounters,
        Family::ProcessorTopology,
        Family::CompilationGateways,
    ])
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
    pub fn availability(self, metadata_visible: bool) -> Result<Availability> {
        if self.requires_metadata() && !metadata_visible {
            return Ok(Availability::MissingMetadata);
        }
        Ok(match self {
            // This capture profile is Azure SQL primary-only; it has no msdb suspect-page source.
            Self::Operation(native::Kind::SuspectPages) => Availability::NotApplicable,
            _ => Availability::Available,
        })
    }
    pub async fn read<R: NativeRead>(
        self,
        reader: &mut R,
        limit: usize,
        owner: Option<&super::subject::Identity>,
    ) -> Result<ReadOutcome> {
        let records = match self {
            Self::InstanceResources => {
                if limit == 0 {
                    return Err(CollectionStop::RowLimit.error());
                }
                let point = crate::resources::read_instance_pressure(reader)
                    .await
                    .map_err(ReadError::into_error)?
                    .observation()?;
                let complete_scope = point.has_complete_population();
                let row = culprit_core::Observation::sample(
                    self.source().name,
                    point.key()?,
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::MssqlInstanceResources(Box::new(point)),
                    )),
                );
                return Ok(ReadOutcome::Observed(Records {
                    values: vec![TelemetryRecord::Operational(row)],
                    complete_scope,
                    error_code: None,
                }));
            }
            Self::MemoryClerks => counter_sets(self.source().name, crate::memory_clerks::read(reader, limit).await?)?,
            Self::TempdbMetadataMemory => {
                let Some(super::subject::Identity::Instance(owner)) = owner else {
                    return Ok(ReadOutcome::NotApplicable);
                };
                let Some(read) = crate::tempdb_metadata_memory::read(reader, owner, limit).await? else {
                    return Ok(ReadOutcome::NotApplicable);
                };
                return Ok(ReadOutcome::Observed(Records {
                    values: counter_sets(self.source().name, read.counters)?,
                    complete_scope: read.complete_scope,
                    error_code: read.error_code,
                }));
            }
            Self::Schedulers => counter_sets(self.source().name, crate::schedulers::read(reader, limit).await?)?,
            Self::ProcessorTopology => {
                let cpu = matches!(owner, Some(super::subject::Identity::Instance(_)));
                let minimum_rows = if cpu { MAX_MSSQL_PROCESSOR_OBSERVATIONS as usize } else { 3 };
                if limit < minimum_rows {
                    return Err(CollectionStop::RowLimit.error());
                }
                culprit_core::facts::mssql::bind_processor_topology(&crate::processors::read(reader, cpu).await?)?
                    .into_iter()
                    .map(TelemetryRecord::Operational)
                    .collect()
            }
            Self::CompilationGateways => crate::compiler_gateways::read(reader, limit)
                .await?
                .iter()
                .map(|gateway| {
                    gateway
                        .sample()
                        .map(culprit_core::facts::mssql::bind_compiler_gateway)
                        .map(TelemetryRecord::Operational)
                })
                .collect::<Result<Vec<_>>>()?,
            Self::Cleanup(family) => {
                let Some(row) = family.read(reader).await? else {
                    return Ok(ReadOutcome::NotApplicable);
                };
                return Ok(ReadOutcome::Observed(Records {
                    complete_scope: row.complete_scope(true),
                    values: vec![TelemetryRecord::Operational(culprit_core::facts::mssql::bind_cleanup_row(row))],
                    error_code: None,
                }));
            }
            Self::Operation(kind) => culprit_core::facts::mssql::bind_operational_rows(
                kind.source().name,
                native::read(reader, kind, limit).await?,
            )?
            .into_iter()
            .map(TelemetryRecord::Operational)
            .collect(),
            Self::FileIo => {
                let facts = crate::storage_io::read(reader, crate::storage_io::Selection::Database, limit).await?;
                culprit_core::facts::mssql::bind_file_io(facts).into_iter().map(TelemetryRecord::Operational).collect()
            }
            Self::PerformanceCounters => {
                let Some(super::subject::Identity::Instance(owner)) = owner else {
                    return Ok(ReadOutcome::NotApplicable);
                };
                let facts = crate::performance::read_for_instance(reader, limit, owner).await?;
                let complete_scope = facts.resource_governor_complete;
                let values = culprit_core::facts::mssql::bind_performance_counters(facts)?
                    .into_iter()
                    .map(TelemetryRecord::Operational)
                    .collect();
                return Ok(ReadOutcome::Observed(Records { values, complete_scope, error_code: None }));
            }
            Self::Queue(kind) => {
                let sample = crate::queues::read(reader, kind).await?;
                return Ok(ReadOutcome::Observed(Records {
                    complete_scope: sample.attribution_complete(),
                    error_code: None,
                    values: vec![TelemetryRecord::Operational(culprit_core::facts::mssql::bind_queue(sample))],
                }));
            }
        };
        Ok(ReadOutcome::Observed(Records::complete(records)))
    }
}

fn counter_sets(source: &str, counters: Vec<NativeCounterSet>) -> Result<Vec<TelemetryRecord>> {
    counters
        .into_iter()
        .map(|counters| culprit_core::Observation::from_counters(source, counters).map(TelemetryRecord::Operational))
        .collect()
}
