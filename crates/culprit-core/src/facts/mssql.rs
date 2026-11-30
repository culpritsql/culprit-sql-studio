//! SQL Server native facts (`MssqlFact`, `MssqlOperationalFact`, `MssqlSourceObservation`).

pub use crate::commit_pipeline::MssqlCommitPipelineFact;
use crate::facts::EngineFact;
use crate::telemetry::*;
use crate::{MeasurementScope, Observation, ObservationBody, Result, Snapshot, source_id};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// SQL Server records carried on [`crate::Snapshot::observations`].
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum MssqlFact {
    IndexedViews(Box<MssqlIndexedViewCatalog>),
    IndexedViewOriginal(RecordedOperationalRead),
    IndexConfiguration(RecordedOperationalRead),
    ManagedInstanceResources(Box<RecordedManagedInstanceResourceRead>),
    PoolSettings(Box<RecordedPoolSettingsRead>),
    SuspectPages(Box<SuspectPageHistoryRead>),
    CachedRuntime(Box<CachedRuntimeRead>),
    MemoryClerks(Box<CapturedOperationalRead>),
    TableMemory(RecordedOperationalRead),
    FullTextPopulation(RecordedOperationalRead),
    ChangeCapture(RecordedChangeCaptureHistories),
    NumaNodes(RecordedOperationalRead),
    ProcessCpuOriginal(RecordedOperationalRead),
    TempdbMetadataMemory(Box<CapturedOperationalRead>),
    HyperscaleLogComponents(Box<CapturedOperationalRead>),
    QueryCompilation(Box<CompilationSnapshot>),
}

fn mssql_facts(snapshot: &Snapshot) -> impl Iterator<Item = &MssqlFact> {
    snapshot.observations.iter().filter_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Mssql(fact)) => Some(fact),
        _ => None,
    })
}

fn mssql_facts_mut(snapshot: &mut Snapshot) -> impl Iterator<Item = &mut MssqlFact> {
    snapshot.observations.iter_mut().filter_map(|obs| match &mut obs.body {
        ObservationBody::Engine(EngineFact::Mssql(fact)) => Some(fact),
        _ => None,
    })
}

fn set_singleton(
    snapshot: &mut Snapshot,
    source: &str,
    scope: MeasurementScope,
    matches_variant: impl Fn(&MssqlFact) -> bool,
    fact: Option<MssqlFact>,
) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mssql(f)) if matches_variant(f)));
    if let Some(fact) = fact {
        snapshot.observations.push(Observation::new(source, scope, ObservationBody::Engine(EngineFact::Mssql(fact))));
    }
}

fn take_singleton<T>(
    snapshot: &mut Snapshot,
    extract: impl Fn(&MssqlFact) -> bool,
    unwrap: impl FnOnce(MssqlFact) -> T,
) -> Option<T> {
    let idx = snapshot
        .observations
        .iter()
        .position(|obs| matches!(&obs.body, ObservationBody::Engine(EngineFact::Mssql(f)) if extract(f)))?;
    match snapshot.observations.remove(idx).body {
        ObservationBody::Engine(EngineFact::Mssql(fact)) => Some(unwrap(fact)),
        _ => None,
    }
}

pub fn indexed_views(snapshot: &Snapshot) -> Option<&MssqlIndexedViewCatalog> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::IndexedViews(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn indexed_views_mut(snapshot: &mut Snapshot) -> Option<&mut MssqlIndexedViewCatalog> {
    mssql_facts_mut(snapshot).find_map(|f| match f {
        MssqlFact::IndexedViews(v) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_indexed_views(snapshot: &mut Snapshot, value: Option<Box<MssqlIndexedViewCatalog>>) {
    set_singleton(
        snapshot,
        source_id::INDEXES,
        MeasurementScope::Database,
        |f| matches!(f, MssqlFact::IndexedViews(_)),
        value.map(MssqlFact::IndexedViews),
    );
}

pub fn indexed_view_originals(snapshot: &Snapshot) -> Vec<RecordedOperationalRead> {
    mssql_facts(snapshot)
        .filter_map(|f| match f {
            MssqlFact::IndexedViewOriginal(v) => Some(v.clone()),
            _ => None,
        })
        .collect()
}

pub fn push_indexed_view_original(snapshot: &mut Snapshot, read: RecordedOperationalRead) {
    snapshot.observations.push(Observation::database(
        source_id::INDEXES,
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::IndexedViewOriginal(read))),
    ));
}

pub fn append_indexed_view_original(snapshot: &mut Snapshot, read: Box<CapturedOperationalRead>) -> Result<()> {
    let mut list = indexed_view_originals(snapshot);
    append_recorded_operational_read(&mut list, read)?;
    set_indexed_view_originals(snapshot, list);
    Ok(())
}

pub fn set_indexed_view_originals(snapshot: &mut Snapshot, list: Vec<RecordedOperationalRead>) {
    snapshot.observations.retain(|obs| {
        !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mssql(MssqlFact::IndexedViewOriginal(_))))
    });
    for read in list {
        push_indexed_view_original(snapshot, read);
    }
}

pub fn index_configurations(snapshot: &Snapshot) -> Vec<RecordedOperationalRead> {
    mssql_facts(snapshot)
        .filter_map(|f| match f {
            MssqlFact::IndexConfiguration(v) => Some(v.clone()),
            _ => None,
        })
        .collect()
}

pub fn push_index_configuration(snapshot: &mut Snapshot, read: RecordedOperationalRead) {
    snapshot.observations.push(Observation::database(
        source_id::INDEXES,
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::IndexConfiguration(read))),
    ));
}

pub fn append_index_configuration(snapshot: &mut Snapshot, read: Box<CapturedOperationalRead>) -> Result<()> {
    let mut list = index_configurations(snapshot);
    append_recorded_operational_read(&mut list, read)?;
    set_index_configurations(snapshot, list);
    Ok(())
}

pub fn set_index_configurations(snapshot: &mut Snapshot, list: Vec<RecordedOperationalRead>) {
    snapshot.observations.retain(|obs| {
        !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mssql(MssqlFact::IndexConfiguration(_))))
    });
    for read in list {
        push_index_configuration(snapshot, read);
    }
}

pub fn managed_instance_resources(snapshot: &Snapshot) -> Option<&RecordedManagedInstanceResourceRead> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::ManagedInstanceResources(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn set_managed_instance_resources(
    snapshot: &mut Snapshot,
    value: Option<Box<RecordedManagedInstanceResourceRead>>,
) {
    set_singleton(
        snapshot,
        MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE,
        MeasurementScope::Server,
        |f| matches!(f, MssqlFact::ManagedInstanceResources(_)),
        value.map(MssqlFact::ManagedInstanceResources),
    );
}

pub fn pool_settings(snapshot: &Snapshot) -> Option<&RecordedPoolSettingsRead> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::PoolSettings(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn set_pool_settings(snapshot: &mut Snapshot, value: Option<Box<RecordedPoolSettingsRead>>) {
    set_singleton(
        snapshot,
        MSSQL_POOL_SETTINGS_SOURCE,
        MeasurementScope::Server,
        |f| matches!(f, MssqlFact::PoolSettings(_)),
        value.map(MssqlFact::PoolSettings),
    );
}

pub fn suspect_pages(snapshot: &Snapshot) -> Option<&SuspectPageHistoryRead> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::SuspectPages(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn take_suspect_pages(snapshot: &mut Snapshot) -> Option<Box<SuspectPageHistoryRead>> {
    take_singleton(
        snapshot,
        |f| matches!(f, MssqlFact::SuspectPages(_)),
        |f| match f {
            MssqlFact::SuspectPages(v) => v,
            _ => unreachable!(),
        },
    )
}

pub fn set_suspect_pages(snapshot: &mut Snapshot, value: Option<Box<SuspectPageHistoryRead>>) {
    set_singleton(
        snapshot,
        source_id::SUSPECT_PAGES,
        MeasurementScope::Database,
        |f| matches!(f, MssqlFact::SuspectPages(_)),
        value.map(MssqlFact::SuspectPages),
    );
}

pub fn cached_runtime(snapshot: &Snapshot) -> Option<&CachedRuntimeRead> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::CachedRuntime(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn cached_runtime_mut(snapshot: &mut Snapshot) -> Option<&mut CachedRuntimeRead> {
    mssql_facts_mut(snapshot).find_map(|f| match f {
        MssqlFact::CachedRuntime(v) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn take_cached_runtime(snapshot: &mut Snapshot) -> Option<Box<CachedRuntimeRead>> {
    take_singleton(
        snapshot,
        |f| matches!(f, MssqlFact::CachedRuntime(_)),
        |f| match f {
            MssqlFact::CachedRuntime(v) => v,
            _ => unreachable!(),
        },
    )
}

pub fn set_cached_runtime(snapshot: &mut Snapshot, value: Option<Box<CachedRuntimeRead>>) {
    set_singleton(
        snapshot,
        CACHED_RUNTIME_READ_SOURCE,
        MeasurementScope::Database,
        |f| matches!(f, MssqlFact::CachedRuntime(_)),
        value.map(MssqlFact::CachedRuntime),
    );
}

pub fn memory_clerks(snapshot: &Snapshot) -> Option<&CapturedOperationalRead> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::MemoryClerks(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn take_memory_clerks(snapshot: &mut Snapshot) -> Option<Box<CapturedOperationalRead>> {
    take_singleton(
        snapshot,
        |f| matches!(f, MssqlFact::MemoryClerks(_)),
        |f| match f {
            MssqlFact::MemoryClerks(v) => v,
            _ => unreachable!(),
        },
    )
}

pub fn set_memory_clerks(snapshot: &mut Snapshot, value: Option<Box<CapturedOperationalRead>>) {
    set_singleton(
        snapshot,
        source_id::MEMORY_CLERKS,
        MeasurementScope::Server,
        |f| matches!(f, MssqlFact::MemoryClerks(_)),
        value.map(MssqlFact::MemoryClerks),
    );
}

pub fn table_memory(snapshot: &Snapshot) -> Vec<RecordedOperationalRead> {
    mssql_facts(snapshot)
        .filter_map(|f| match f {
            MssqlFact::TableMemory(v) => Some(v.clone()),
            _ => None,
        })
        .collect()
}

pub fn set_table_memory(snapshot: &mut Snapshot, list: Vec<RecordedOperationalRead>) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mssql(MssqlFact::TableMemory(_)))));
    for read in list {
        snapshot.observations.push(Observation::database(
            MSSQL_TABLE_MEMORY_SOURCE,
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::TableMemory(read))),
        ));
    }
}

pub fn append_table_memory(snapshot: &mut Snapshot, read: Box<CapturedOperationalRead>) -> Result<()> {
    let mut list = table_memory(snapshot);
    append_recorded_operational_read(&mut list, read)?;
    set_table_memory(snapshot, list);
    Ok(())
}

pub fn full_text_populations(snapshot: &Snapshot) -> Vec<RecordedOperationalRead> {
    mssql_facts(snapshot)
        .filter_map(|f| match f {
            MssqlFact::FullTextPopulation(v) => Some(v.clone()),
            _ => None,
        })
        .collect()
}

pub fn set_full_text_populations(snapshot: &mut Snapshot, list: Vec<RecordedOperationalRead>) {
    snapshot.observations.retain(|obs| {
        !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mssql(MssqlFact::FullTextPopulation(_))))
    });
    for read in list {
        snapshot.observations.push(Observation::database(
            MSSQL_FULL_TEXT_POPULATIONS_SOURCE,
            ObservationBody::Engine(EngineFact::Mssql(MssqlFact::FullTextPopulation(read))),
        ));
    }
}

pub fn append_full_text_population(snapshot: &mut Snapshot, read: Box<CapturedOperationalRead>) -> Result<()> {
    let mut list = full_text_populations(snapshot);
    append_recorded_operational_read(&mut list, read)?;
    set_full_text_populations(snapshot, list);
    Ok(())
}

pub fn change_capture(snapshot: &Snapshot) -> Option<&RecordedChangeCaptureHistories> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::ChangeCapture(v) => Some(v),
        _ => None,
    })
}

pub fn change_capture_originals(snapshot: &Snapshot, family: MssqlChangeCaptureFamily) -> &[RecordedOperationalRead] {
    change_capture(snapshot).map_or(&[], |histories| histories.originals(family))
}

pub fn set_change_capture(snapshot: &mut Snapshot, value: RecordedChangeCaptureHistories) {
    let non_empty = !value.originals(MssqlChangeCaptureFamily::Cdc).is_empty()
        || !value.originals(MssqlChangeCaptureFamily::ChangeFeed).is_empty();
    set_singleton(
        snapshot,
        MSSQL_CDC_STATUS_SOURCE,
        MeasurementScope::Database,
        |f| matches!(f, MssqlFact::ChangeCapture(_)),
        non_empty.then_some(MssqlFact::ChangeCapture(value)),
    );
}

pub fn append_change_capture(
    snapshot: &mut Snapshot,
    family: MssqlChangeCaptureFamily,
    read: Box<CapturedOperationalRead>,
) -> Result<()> {
    let mut histories = change_capture(snapshot).cloned().unwrap_or_default();
    histories.append(family, read)?;
    set_change_capture(snapshot, histories);
    Ok(())
}

pub fn numa_nodes(snapshot: &Snapshot) -> Vec<RecordedOperationalRead> {
    mssql_facts(snapshot)
        .filter_map(|f| match f {
            MssqlFact::NumaNodes(v) => Some(v.clone()),
            _ => None,
        })
        .collect()
}

pub fn push_numa_node(snapshot: &mut Snapshot, read: RecordedOperationalRead) {
    snapshot.observations.push(Observation::server(
        MSSQL_CPU_NODES_SOURCE,
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::NumaNodes(read))),
    ));
}

pub fn set_numa_nodes(snapshot: &mut Snapshot, list: Vec<RecordedOperationalRead>) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mssql(MssqlFact::NumaNodes(_)))));
    for read in list {
        push_numa_node(snapshot, read);
    }
}

pub fn append_numa_node(snapshot: &mut Snapshot, read: Box<CapturedOperationalRead>) -> Result<()> {
    let mut list = numa_nodes(snapshot);
    append_recorded_operational_read(&mut list, read)?;
    set_numa_nodes(snapshot, list);
    Ok(())
}

pub fn process_cpu_originals(snapshot: &Snapshot) -> Vec<RecordedOperationalRead> {
    mssql_facts(snapshot)
        .filter_map(|f| match f {
            MssqlFact::ProcessCpuOriginal(v) => Some(v.clone()),
            _ => None,
        })
        .collect()
}

pub fn push_process_cpu_original(snapshot: &mut Snapshot, read: RecordedOperationalRead) {
    snapshot.observations.push(Observation::server(
        INSTANCE_RESOURCES_SOURCE,
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ProcessCpuOriginal(read))),
    ));
}

pub fn set_process_cpu_originals(snapshot: &mut Snapshot, list: Vec<RecordedOperationalRead>) {
    snapshot.observations.retain(|obs| {
        !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ProcessCpuOriginal(_))))
    });
    for read in list {
        push_process_cpu_original(snapshot, read);
    }
}

pub fn append_process_cpu_original(snapshot: &mut Snapshot, read: Box<CapturedOperationalRead>) -> Result<()> {
    let mut list = process_cpu_originals(snapshot);
    append_recorded_operational_read(&mut list, read)?;
    set_process_cpu_originals(snapshot, list);
    Ok(())
}

pub fn tempdb_metadata_memory(snapshot: &Snapshot) -> Option<&CapturedOperationalRead> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::TempdbMetadataMemory(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn take_tempdb_metadata_memory(snapshot: &mut Snapshot) -> Option<Box<CapturedOperationalRead>> {
    take_singleton(
        snapshot,
        |f| matches!(f, MssqlFact::TempdbMetadataMemory(_)),
        |f| match f {
            MssqlFact::TempdbMetadataMemory(v) => v,
            _ => unreachable!(),
        },
    )
}

pub fn set_tempdb_metadata_memory(snapshot: &mut Snapshot, value: Option<Box<CapturedOperationalRead>>) {
    set_singleton(
        snapshot,
        source_id::TEMPDB_METADATA_MEMORY,
        MeasurementScope::Server,
        |f| matches!(f, MssqlFact::TempdbMetadataMemory(_)),
        value.map(MssqlFact::TempdbMetadataMemory),
    );
}

pub fn hyperscale_log_components(snapshot: &Snapshot) -> Option<&CapturedOperationalRead> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::HyperscaleLogComponents(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn hyperscale_log_components_mut(snapshot: &mut Snapshot) -> Option<&mut CapturedOperationalRead> {
    mssql_facts_mut(snapshot).find_map(|f| match f {
        MssqlFact::HyperscaleLogComponents(v) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn take_hyperscale_log_components(snapshot: &mut Snapshot) -> Option<Box<CapturedOperationalRead>> {
    take_singleton(
        snapshot,
        |f| matches!(f, MssqlFact::HyperscaleLogComponents(_)),
        |f| match f {
            MssqlFact::HyperscaleLogComponents(v) => v,
            _ => unreachable!(),
        },
    )
}

pub fn set_hyperscale_log_components(snapshot: &mut Snapshot, value: Option<Box<CapturedOperationalRead>>) {
    set_singleton(
        snapshot,
        HYPERSCALE_LOG_COMPONENTS_SOURCE,
        MeasurementScope::Database,
        |f| matches!(f, MssqlFact::HyperscaleLogComponents(_)),
        value.map(MssqlFact::HyperscaleLogComponents),
    );
}

pub fn query_compilation(snapshot: &Snapshot) -> Option<&CompilationSnapshot> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::QueryCompilation(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn query_compilation_mut(snapshot: &mut Snapshot) -> Option<&mut CompilationSnapshot> {
    mssql_facts_mut(snapshot).find_map(|f| match f {
        MssqlFact::QueryCompilation(v) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_query_compilation(snapshot: &mut Snapshot, value: Option<CompilationSnapshot>) {
    set_singleton(
        snapshot,
        source_id::QUERY_COMPILATION,
        MeasurementScope::Database,
        |f| matches!(f, MssqlFact::QueryCompilation(_)),
        value.map(|v| MssqlFact::QueryCompilation(Box::new(v))),
    );
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum MssqlOperationalFact {
    MssqlDatabaseFile(Box<MssqlDatabaseFile>),
    MssqlInstanceResources(Box<MssqlInstanceResourceObservation>),
    MssqlWorkerStarvation(Box<MssqlWorkerStarvationPoint>),
    MssqlCurrentExecutionProfile(Box<MssqlCurrentExecutionProfilePoint>),
    MssqlOutOfMemory(Box<MssqlOutOfMemoryObservation>),
    MssqlExtendedEvent(Box<MssqlExtendedEventObservation>),
    MssqlAgentJob(Box<MssqlAgentJob>),
    MssqlAgentStep(Box<MssqlAgentStep>),
    MssqlAgentHistory(Box<MssqlAgentHistory>),
    MssqlAgentContext(Box<MssqlAgentContext>),
    MssqlCdc(Box<MssqlCdcObservation>),
    MssqlChangeFeed(Box<MssqlChangeFeedObservation>),
    MssqlBackupHistory(Box<MssqlBackupHistoryObservation>),
    MssqlColumnstoreRowgroup(Box<MssqlColumnstoreRowgroup>),
    MssqlTableMemory(Box<MssqlTableMemory>),
    MssqlFullTextPopulation(Box<MssqlFullTextPopulation>),
    MssqlCleanupHorizon(MssqlCleanupHorizon),
    MssqlPersistentVersionStore(Box<MssqlPersistentVersionStore>),
    MssqlStatementGrants(Box<StatementGrantStatistics>),
    MssqlCacheEntryMemory(Box<MssqlCacheEntryMemory>),
    MssqlIndexOperations(Box<MssqlIndexOperations>),
    MssqlTable(Box<MssqlTableSnapshot>),
    MssqlStatistics(Box<MssqlStatisticsSnapshot>),
    MssqlIndex(Box<MssqlIndexSnapshot>),
    MssqlMissingIndex(Box<MssqlMissingIndexSnapshot>),
    MssqlQueryCompilation(Box<MssqlQueryCompilation>),
    HyperscaleLogComponent(Box<HyperscaleLogComponent>),
    MssqlCachedRuntime(Box<CachedStatementRuntime>),
    SuspectPages(Box<MssqlSuspectPageHistory>),
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum MssqlSourceObservation {
    MssqlReadableResources(Box<MssqlReadableResourceHistory>),
    MssqlManagedInstanceResources(Box<MssqlManagedInstanceResourceHistory>),
    SuspectPages {
        snapshot: StateSnapshotDescription,
        native_database: Box<NativeIdentity>,
        database_writable: bool,
    },
    BackupHistory {
        snapshot: StateSnapshotDescription,
        scope: Box<MssqlBackupHistoryScope>,
        database_writable: bool,
    },
    MssqlAgentJobs {
        snapshot: StateSnapshotDescription,
        metadata: Box<MssqlAgentJobsMetadata>,
    },
    CacheEntryMemory {
        snapshot: StateSnapshotDescription,
        focus: Box<CacheEntryMemoryFocus>,
    },
    MssqlPoolCurrent {
        snapshot: StateSnapshotDescription,
        authority: Box<MssqlPoolCurrentAuthority>,
    },
    MssqlPoolSettings {
        snapshot: StateSnapshotDescription,
        membership: Box<MssqlPoolSettingsMembership>,
    },
    MssqlReplication {
        snapshot: StateSnapshotDescription,
        scope: Box<MssqlReplicationScope>,
        database_writable: bool,
    },
    TableMemory {
        snapshot: StateSnapshotDescription,
        target: Box<MssqlObjectIdentity>,
        metadata: Box<MssqlTableMemoryMetadata>,
        database_writable: bool,
    },
    ColumnstoreRowgroups {
        snapshot: StateSnapshotDescription,
        target: Box<MssqlColumnstoreTarget>,
        index_type: u8,
        database_writable: bool,
    },
    FullTextPopulations {
        snapshot: StateSnapshotDescription,
        target: Box<MssqlFullTextPopulationTarget>,
        metadata: Box<MssqlFullTextPopulationMetadata>,
        database_writable: bool,
    },
}
