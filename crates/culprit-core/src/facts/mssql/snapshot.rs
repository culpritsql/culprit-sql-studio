//! Typed SQL Server snapshot accessors over [`crate::SnapshotDraft::observations`].

use crate::facts::singleton::snapshot_field;
use culprit_mssql::{
    catalog::{database_properties::DatabasePropertiesRead, indexes::MssqlIndexedViewCatalog},
    operations::{full_text_populations::MSSQL_FULL_TEXT_POPULATIONS_SOURCE, table_memory::MSSQL_TABLE_MEMORY_SOURCE},
    plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
    resources::{instance::INSTANCE_RESOURCES_SOURCE, numa_nodes::MSSQL_CPU_NODES_SOURCE},
};

use culprit_mssql::native_failures::extended_events::MssqlExtendedEventsSnapshot;

use culprit_mssql::labelled::{Attach, AttachedRead, labelled};
use culprit_mssql_portable::capture::{LabelledSection, MssqlChangeCaptureFamily};

use super::MssqlFact;
use crate::facts::{
    EngineFact,
    recorded::{RecordedReads, recorded_reads},
};
use crate::retained_synthesis::collected_evidence::own::RecordInScan;
use crate::telemetry::*;
use crate::{Observation, ObservationBody, SnapshotDraft as Snapshot};
use culprit_model::{MeasurementScope, error::Result, error_detail::DeliveryProblem};
use culprit_mssql::{memory_failures::MemoryFailureSnapshot, own_scans::SavedFacts};

fn mssql_facts(snapshot: &Snapshot) -> impl Iterator<Item = &MssqlFact> {
    snapshot.observations.iter().filter_map(|obs| match &obs.body {
        ObservationBody::Engine(EngineFact::Mssql(fact)) => Some(fact),
        _ => None,
    })
}

/// What a saved capture says about the whole scan, and its place there.
impl RecordInScan for SavedFacts {
    fn record(self, snapshot: &mut Snapshot) {
        if let Some(facts) = self.scan {
            snapshot.native = Some(facts.into());
        }
        let Some(counters) = self.index_counters else { return };
        for table in &mut snapshot.tables {
            table.forwarded_fetches = counters.forwarded_fetches(&table.schema, &table.name);
        }
        for index in &mut snapshot.indexes {
            let Some(contention) = counters.contention(&index.schema, &index.table, &index.name).cloned() else {
                continue;
            };
            match index.mssql_mut() {
                Some(own) => own.contention = Some(contention),
                None => index.native = Some(contention.into()),
            }
        }
    }
}

snapshot_field!(Mssql, MssqlFact::IndexedViews(MssqlIndexedViewCatalog) => indexed_views,
    edit indexed_views_mut,
    set set_indexed_views(Box<MssqlIndexedViewCatalog>)
);

pub const INDEXED_VIEW_ORIGINALS: RecordedReads =
    recorded_reads!(Mssql, MssqlFact::IndexedViewOriginal, culprit_model::coverage::sources::INDEXES, Database);

pub const INDEX_CONFIGURATIONS: RecordedReads =
    recorded_reads!(Mssql, MssqlFact::IndexConfiguration, culprit_model::coverage::sources::INDEXES, Database);

snapshot_field!(Mssql, MssqlFact::ManagedInstanceResources(RecordedManagedInstanceResourceRead) => managed_instance_resources,
    set set_managed_instance_resources(Box<RecordedManagedInstanceResourceRead>)
);

snapshot_field!(Mssql, MssqlFact::PoolSettings(RecordedPoolSettingsRead) => pool_settings,
    set set_pool_settings(Box<RecordedPoolSettingsRead>)
);

/// Original runtime read outcomes, including partial reads without admitted counters.
pub fn cached_runtime_sources(snapshot: &Snapshot) -> impl Iterator<Item = &culprit_model::SourceOutcome> {
    snapshot.sources.iter().filter(|source| source.source == CACHED_RUNTIME_READ_SOURCE)
}

snapshot_field!(Mssql, MssqlFact::CachedRuntime(CachedRuntimeRead) => cached_runtime,
    edit cached_runtime_mut,
    take take_cached_runtime,
    set set_cached_runtime(Box<CachedRuntimeRead>)
);

fn is_section(section: LabelledSection) -> impl Fn(&EngineFact) -> bool {
    move |fact| matches!(fact, EngineFact::Mssql(MssqlFact::Section { section: owner, .. }) if *owner == section)
}

pub fn saved_section(snapshot: &Snapshot, section: LabelledSection) -> Option<&CapturedOperationalRead> {
    match snapshot.singleton(is_section(section)).ok()?? {
        EngineFact::Mssql(MssqlFact::Section { read, .. }) => Some(read),
        _ => None,
    }
}

pub fn saved_section_mut(snapshot: &mut Snapshot, section: LabelledSection) -> Option<&mut CapturedOperationalRead> {
    match snapshot.singleton_mut(is_section(section)).ok()?? {
        EngineFact::Mssql(MssqlFact::Section { read, .. }) => Some(read),
        _ => None,
    }
}

pub fn set_saved_section(
    snapshot: &mut Snapshot,
    section: LabelledSection,
    read: Option<Box<CapturedOperationalRead>>,
) -> Result<()> {
    snapshot.replace_singleton(is_section(section), read.map(|read| MssqlFact::Section { section, read }))
}

/// Attach a saved read to a scan that has none, unless the scan read the same numbers itself.
pub fn attach_section(
    snapshot: &mut Snapshot,
    section: LabelledSection,
    read: Box<CapturedOperationalRead>,
) -> Result<()> {
    let Attach::Allowed { scope, .. } = labelled(section).attach else {
        return Err(DeliveryProblem::InvalidContract.error());
    };
    if snapshot.singleton(is_section(section))?.is_some()
        || !crate::analysis::labelled::leaves_room_for_saved(section, snapshot)
    {
        return Err(DeliveryProblem::Conflict.error());
    }
    if scope == MeasurementScope::Database && !snapshot.matches_captured_database(&read.description.target) {
        return Err(DeliveryProblem::InvalidContract.error());
    }
    set_saved_section(snapshot, section, Some(read))
}

/// The saved read of a section of labels and values that the scan carries.
pub fn attached_section(
    snapshot: &Snapshot,
    section: LabelledSection,
) -> Option<AttachedRead<'_, CollectionDescription, Observation>> {
    fn attached(fact: &EngineFact) -> Option<(LabelledSection, AttachedRead<'_, CollectionDescription, Observation>)> {
        let EngineFact::Mssql(fact) = fact else { return None };
        fact.attached_section()
    }
    let fact = snapshot.singleton(|fact| attached(fact).is_some_and(|(owner, _)| owner == section)).ok()??;
    attached(fact).map(|(_, read)| read)
}

pub const TABLE_MEMORY: RecordedReads =
    recorded_reads!(Mssql, MssqlFact::TableMemory, MSSQL_TABLE_MEMORY_SOURCE, Database);

pub const FULL_TEXT_POPULATIONS: RecordedReads =
    recorded_reads!(Mssql, MssqlFact::FullTextPopulation, MSSQL_FULL_TEXT_POPULATIONS_SOURCE, Database);

snapshot_field!(Mssql, MssqlFact::ChangeCapture(RecordedChangeCaptureHistories) => change_capture
);

pub fn change_capture_originals(snapshot: &Snapshot, family: MssqlChangeCaptureFamily) -> &[RecordedOperationalRead] {
    change_capture(snapshot).map_or(&[], |histories| histories.originals(family))
}

pub fn set_change_capture(snapshot: &mut Snapshot, value: RecordedChangeCaptureHistories) -> Result<()> {
    let non_empty = culprit_mssql::facts::snapshot::change_capture_has_originals(
        value.originals(MssqlChangeCaptureFamily::Cdc).len(),
        value.originals(MssqlChangeCaptureFamily::ChangeFeed).len(),
    );
    snapshot.replace_singleton(change_capture::SELECT, non_empty.then(|| MssqlFact::ChangeCapture(Box::new(value))))
}

pub fn append_change_capture(
    snapshot: &mut Snapshot,
    family: MssqlChangeCaptureFamily,
    read: Box<CapturedOperationalRead>,
) -> Result<()> {
    if let Some(EngineFact::Mssql(MssqlFact::ChangeCapture(histories))) =
        snapshot.singleton_mut(change_capture::SELECT)?
    {
        return histories.append(family, read);
    }
    let mut histories = RecordedChangeCaptureHistories::default();
    histories.append(family, read)?;
    set_change_capture(snapshot, histories)
}

pub const NUMA_NODES: RecordedReads = recorded_reads!(Mssql, MssqlFact::NumaNodes, MSSQL_CPU_NODES_SOURCE, Server);

/// Does a missing instance section leave any original inputs or coverage unexplained?
pub fn has_instance_resource_inputs(snapshot: &Snapshot) -> bool {
    culprit_mssql::facts::snapshot::has_instance_resource_sources(
        mssql_facts(snapshot).any(|fact| matches!(fact, MssqlFact::ProcessCpuOriginal(_))),
        snapshot.pressure.as_ref().is_some_and(|pressure| pressure.native.instance_resources.is_some()),
        &snapshot.sources,
    )
}

pub const PROCESS_CPU_ORIGINALS: RecordedReads =
    recorded_reads!(Mssql, MssqlFact::ProcessCpuOriginal, INSTANCE_RESOURCES_SOURCE, Server);

snapshot_field!(Mssql, MssqlFact::QueryCompilation(CompilationSnapshot) => query_compilation,
    edit query_compilation_mut,
    set set_query_compilation(CompilationSnapshot)
);

pub fn agent_jobs(snapshot: &Snapshot) -> Option<(&MssqlAgentJobsSnapshot, bool)> {
    match snapshot.jobs_fact().ok()?? {
        EngineFact::Mssql(MssqlFact::AgentJobs { snapshot, read_complete }) => {
            Some((snapshot.as_ref(), *read_complete))
        }
        _ => None,
    }
}

pub fn set_agent_jobs(snapshot: &mut Snapshot, value: Option<(Box<MssqlAgentJobsSnapshot>, bool)>) -> Result<()> {
    snapshot.replace_singleton(
        EngineFact::is_jobs_fact,
        value.map(|(snapshot, read_complete)| MssqlFact::AgentJobs { snapshot, read_complete }),
    )
}

snapshot_field!(Mssql, MssqlFact::ExtendedEvents(MssqlExtendedEventsSnapshot) => extended_events,
    via EngineFact::is_native_failures_fact,
    edit extended_events_mut,
    set set_extended_events(MssqlExtendedEventsSnapshot)
);

snapshot_field!(Mssql, MssqlFact::MemoryFailures(MemoryFailureSnapshot) => memory_failures,
    edit memory_failures_mut,
    set set_memory_failures(MemoryFailureSnapshot)
);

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

snapshot_field!(Mssql, MssqlFact::Storage(StorageRead) => storage_read,
    edit storage_read_mut,
    take take_storage_read,
    set set_storage_read(Box<StorageRead>)
);

snapshot_field!(Mssql, MssqlFact::DatabasePropertiesRead(DatabasePropertiesRead) => database_properties,
    take take_database_properties,
    set set_database_properties(Box<DatabasePropertiesRead>)
);

snapshot_field!(Mssql, MssqlFact::PageWaits(PageWaitSnapshot) => page_waits,
    edit page_waits_mut,
    set set_page_waits(PageWaitSnapshot)
);

snapshot_field!(Mssql, MssqlFact::TaskSpaceRead(TaskSpaceSnapshot) => task_space,
    edit task_space_mut,
    set set_task_space(TaskSpaceSnapshot)
);

snapshot_field!(Mssql, MssqlFact::CompilerAdmission(CompilerAdmissionSnapshot) => compiler_admission,
    edit compiler_admission_mut,
    set set_compiler_admission(CompilerAdmissionSnapshot)
);

snapshot_field!(Mssql, MssqlFact::DatabasePerformanceCounters(RecordedOperationalRead) => database_performance_counters,
    edit database_performance_counters_mut,
    set set_database_performance_counters(RecordedOperationalRead)
);
