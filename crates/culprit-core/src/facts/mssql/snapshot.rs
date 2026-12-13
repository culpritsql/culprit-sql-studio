//! Typed SQL Server snapshot accessors over [`crate::SnapshotDraft::observations`].

use culprit_mssql::{
    agent_jobs::JOBS as MSSQL_AGENT_JOBS_SOURCE,
    catalog::{
        database_properties::{DATABASE_PROPERTIES_SOURCE, DatabasePropertiesRead},
        indexes::MssqlIndexedViewCatalog,
    },
    operations::{
        cdc::MSSQL_CDC_STATUS_SOURCE, full_text_populations::MSSQL_FULL_TEXT_POPULATIONS_SOURCE,
        table_memory::MSSQL_TABLE_MEMORY_SOURCE,
    },
    plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
    resources::{
        hyperscale_log_components::HYPERSCALE_LOG_COMPONENTS_SOURCE, instance::INSTANCE_RESOURCES_SOURCE,
        numa_nodes::MSSQL_CPU_NODES_SOURCE, pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
    },
};

use culprit_mssql::native_failures::extended_events::MssqlExtendedEventsSnapshot;

use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;

use super::MssqlFact;
use crate::facts::EngineFact;
use crate::telemetry::*;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot, source_id};
use culprit_model::{MeasurementScope, error::Result};
use culprit_mssql::memory_failures::MemoryFailureSnapshot;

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
        culprit_model::coverage::sources::INDEXES,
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
        culprit_model::coverage::sources::INDEXES,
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
        culprit_model::coverage::sources::INDEXES,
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

/// Original runtime read outcomes, including partial reads without admitted counters.
pub fn cached_runtime_sources(snapshot: &Snapshot) -> impl Iterator<Item = &culprit_model::SourceOutcome> {
    snapshot.sources.iter().filter(|source| source.source == CACHED_RUNTIME_READ_SOURCE)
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

pub(crate) fn memory_clerk_samples(
    snapshot: &Snapshot,
) -> impl Iterator<Item = &culprit_model::native_counters::NativeCounterSet> {
    snapshot
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.native.resource_counters.as_deref())
        .unwrap_or_default()
        .iter()
        .filter(|sample| culprit_mssql::resources::memory_clerks::memory_clerk_candidate(sample))
}

/// A shared historical read cannot supplement a second memory-clerk population or
/// turn a current database scan into evidence for that historical member.
pub fn append_memory_clerks(snapshot: &mut Snapshot, read: Box<CapturedOperationalRead>) -> Result<()> {
    if memory_clerks(snapshot).is_some() || memory_clerk_samples(snapshot).next().is_some() {
        return Err(culprit_model::error_detail::DeliveryProblem::Conflict.error());
    }
    set_memory_clerks(snapshot, Some(read));
    Ok(())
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
        MssqlFact::ChangeCapture(v) => Some(v.as_ref()),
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
        non_empty.then(|| MssqlFact::ChangeCapture(Box::new(value))),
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

/// Does a missing instance section leave any original inputs or coverage unexplained?
pub fn has_instance_resource_inputs(snapshot: &Snapshot) -> bool {
    mssql_facts(snapshot).any(|fact| matches!(fact, MssqlFact::ProcessCpuOriginal(_)))
        || snapshot.pressure.as_ref().is_some_and(|pressure| pressure.native.instance_resources.is_some())
        || snapshot
            .sources
            .iter()
            .any(|source| matches!(source.source.as_str(), INSTANCE_RESOURCES_SOURCE | source_id::SCHEDULERS))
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

pub fn agent_jobs(snapshot: &Snapshot) -> Option<(&MssqlAgentJobsSnapshot, bool)> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::AgentJobs { snapshot, read_complete } => Some((snapshot.as_ref(), *read_complete)),
        _ => None,
    })
}

pub fn set_agent_jobs(snapshot: &mut Snapshot, value: Option<(Box<MssqlAgentJobsSnapshot>, bool)>) {
    set_singleton(
        snapshot,
        MSSQL_AGENT_JOBS_SOURCE,
        MeasurementScope::Server,
        |f| matches!(f, MssqlFact::AgentJobs { .. }),
        value.map(|(snapshot, read_complete)| MssqlFact::AgentJobs { snapshot, read_complete }),
    );
}

pub fn take_agent_jobs(snapshot: &mut Snapshot) -> Option<(Box<MssqlAgentJobsSnapshot>, bool)> {
    take_singleton(
        snapshot,
        |f| matches!(f, MssqlFact::AgentJobs { .. }),
        |f| match f {
            MssqlFact::AgentJobs { snapshot, read_complete } => (snapshot, read_complete),
            _ => unreachable!(),
        },
    )
}

pub fn extended_events(snapshot: &Snapshot) -> Option<&MssqlExtendedEventsSnapshot> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::ExtendedEvents(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn extended_events_mut(snapshot: &mut Snapshot) -> Option<&mut MssqlExtendedEventsSnapshot> {
    mssql_facts_mut(snapshot).find_map(|f| match f {
        MssqlFact::ExtendedEvents(v) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_extended_events(snapshot: &mut Snapshot, value: Option<MssqlExtendedEventsSnapshot>) {
    let source = value.as_ref().map_or(source_id::NATIVE_FAILURES, |v| v.source.as_str()).to_owned();
    set_singleton(
        snapshot,
        &source,
        MeasurementScope::Server,
        |f| matches!(f, MssqlFact::ExtendedEvents(_)),
        value.map(|v| MssqlFact::ExtendedEvents(Box::new(v))),
    );
}

pub fn memory_failures(snapshot: &Snapshot) -> Option<&MemoryFailureSnapshot> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::MemoryFailures(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn memory_failures_mut(snapshot: &mut Snapshot) -> Option<&mut MemoryFailureSnapshot> {
    mssql_facts_mut(snapshot).find_map(|f| match f {
        MssqlFact::MemoryFailures(v) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_memory_failures(snapshot: &mut Snapshot, value: Option<MemoryFailureSnapshot>) {
    let scope = value.as_ref().map_or(MeasurementScope::Server, |v| v.scope);
    let source = value.as_ref().map_or(source_id::MEMORY_FAILURES, |v| v.source.as_str()).to_owned();
    set_singleton(
        snapshot,
        &source,
        scope,
        |f| matches!(f, MssqlFact::MemoryFailures(_)),
        value.map(|v| MssqlFact::MemoryFailures(Box::new(v))),
    );
}

pub fn cleanups(snapshot: &Snapshot) -> impl Iterator<Item = &CleanupSnapshot> {
    mssql_facts(snapshot).filter_map(|f| match f {
        MssqlFact::Cleanup(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn push_cleanup(snapshot: &mut Snapshot, value: CleanupSnapshot) {
    let source = value.source.clone();
    snapshot.observations.push(Observation::database(
        source,
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::Cleanup(Box::new(value)))),
    ));
}

pub fn set_cleanups(snapshot: &mut Snapshot, values: Vec<CleanupSnapshot>) {
    clear_cleanups(snapshot);
    for value in values {
        push_cleanup(snapshot, value);
    }
}

pub fn clear_cleanups(snapshot: &mut Snapshot) {
    snapshot
        .observations
        .retain(|obs| !matches!(&obs.body, ObservationBody::Engine(EngineFact::Mssql(MssqlFact::Cleanup(_)))));
}

pub fn storage_read(snapshot: &Snapshot) -> Option<&StorageRead> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::Storage(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn storage_read_mut(snapshot: &mut Snapshot) -> Option<&mut StorageRead> {
    mssql_facts_mut(snapshot).find_map(|f| match f {
        MssqlFact::Storage(v) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn take_storage_read(snapshot: &mut Snapshot) -> Option<Box<StorageRead>> {
    take_singleton(
        snapshot,
        |f| matches!(f, MssqlFact::Storage(_)),
        |f| match f {
            MssqlFact::Storage(v) => v,
            _ => unreachable!(),
        },
    )
}

pub fn set_storage_read(snapshot: &mut Snapshot, value: Option<Box<StorageRead>>) {
    set_singleton(
        snapshot,
        source_id::FILE_CAPACITY,
        MeasurementScope::Database,
        |f| matches!(f, MssqlFact::Storage(_)),
        value.map(MssqlFact::Storage),
    );
}

pub fn database_properties(snapshot: &Snapshot) -> Option<&DatabasePropertiesRead> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::DatabasePropertiesRead(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn take_database_properties(snapshot: &mut Snapshot) -> Option<Box<DatabasePropertiesRead>> {
    take_singleton(
        snapshot,
        |f| matches!(f, MssqlFact::DatabasePropertiesRead(_)),
        |f| match f {
            MssqlFact::DatabasePropertiesRead(v) => v,
            _ => unreachable!(),
        },
    )
}

pub fn set_database_properties(snapshot: &mut Snapshot, value: Option<Box<DatabasePropertiesRead>>) {
    set_singleton(
        snapshot,
        DATABASE_PROPERTIES_SOURCE,
        MeasurementScope::Database,
        |f| matches!(f, MssqlFact::DatabasePropertiesRead(_)),
        value.map(MssqlFact::DatabasePropertiesRead),
    );
}

pub fn page_waits(snapshot: &Snapshot) -> Option<&PageWaitSnapshot> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::PageWaits(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn page_waits_mut(snapshot: &mut Snapshot) -> Option<&mut PageWaitSnapshot> {
    mssql_facts_mut(snapshot).find_map(|f| match f {
        MssqlFact::PageWaits(v) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_page_waits(snapshot: &mut Snapshot, value: Option<PageWaitSnapshot>) {
    set_singleton(
        snapshot,
        source_id::PAGE_WAIT_TARGETS,
        MeasurementScope::Database,
        |f| matches!(f, MssqlFact::PageWaits(_)),
        value.map(|v| MssqlFact::PageWaits(Box::new(v))),
    );
}

pub fn task_space(snapshot: &Snapshot) -> Option<&TaskSpaceSnapshot> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::TaskSpaceRead(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn task_space_mut(snapshot: &mut Snapshot) -> Option<&mut TaskSpaceSnapshot> {
    mssql_facts_mut(snapshot).find_map(|f| match f {
        MssqlFact::TaskSpaceRead(v) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_task_space(snapshot: &mut Snapshot, value: Option<TaskSpaceSnapshot>) {
    set_singleton(
        snapshot,
        source_id::TASK_SPACE,
        MeasurementScope::Server,
        |f| matches!(f, MssqlFact::TaskSpaceRead(_)),
        value.map(|v| MssqlFact::TaskSpaceRead(Box::new(v))),
    );
}

pub fn compiler_admission(snapshot: &Snapshot) -> Option<&CompilerAdmissionSnapshot> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::CompilerAdmission(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn compiler_admission_mut(snapshot: &mut Snapshot) -> Option<&mut CompilerAdmissionSnapshot> {
    mssql_facts_mut(snapshot).find_map(|f| match f {
        MssqlFact::CompilerAdmission(v) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_compiler_admission(snapshot: &mut Snapshot, value: Option<CompilerAdmissionSnapshot>) {
    set_singleton(
        snapshot,
        source_id::COMPILATION_GATEWAYS,
        MeasurementScope::Server,
        |f| matches!(f, MssqlFact::CompilerAdmission(_)),
        value.map(|v| MssqlFact::CompilerAdmission(Box::new(v))),
    );
}

pub fn database_performance_counters(snapshot: &Snapshot) -> Option<&RecordedPerformanceCounters> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::DatabasePerformanceCounters(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn database_performance_counters_mut(snapshot: &mut Snapshot) -> Option<&mut RecordedPerformanceCounters> {
    mssql_facts_mut(snapshot).find_map(|f| match f {
        MssqlFact::DatabasePerformanceCounters(v) => Some(v.as_mut()),
        _ => None,
    })
}

pub fn set_database_performance_counters(snapshot: &mut Snapshot, value: Option<RecordedPerformanceCounters>) {
    set_singleton(
        snapshot,
        source_id::PERFORMANCE_COUNTERS,
        MeasurementScope::Database,
        |f| matches!(f, MssqlFact::DatabasePerformanceCounters(_)),
        value.map(|v| MssqlFact::DatabasePerformanceCounters(Box::new(v))),
    );
}

pub fn runtime_fragments(snapshot: &Snapshot) -> Option<&RecordedQueryHistoryRead> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::RuntimeFragments(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn set_runtime_fragments(snapshot: &mut Snapshot, value: Option<Box<RecordedQueryHistoryRead>>) {
    set_singleton(
        snapshot,
        source_id::QUERY_STORE,
        MeasurementScope::Database,
        |f| matches!(f, MssqlFact::RuntimeFragments(_)),
        value.map(MssqlFact::RuntimeFragments),
    );
}

pub fn query_wait_fragments(snapshot: &Snapshot) -> Option<&RecordedQueryHistoryRead> {
    mssql_facts(snapshot).find_map(|f| match f {
        MssqlFact::QueryWaitFragments(v) => Some(v.as_ref()),
        _ => None,
    })
}

pub fn set_query_wait_fragments(snapshot: &mut Snapshot, value: Option<Box<RecordedQueryHistoryRead>>) {
    set_singleton(
        snapshot,
        culprit_model::coverage::sources::QUERY_WAITS,
        MeasurementScope::Database,
        |f| matches!(f, MssqlFact::QueryWaitFragments(_)),
        value.map(MssqlFact::QueryWaitFragments),
    );
}
