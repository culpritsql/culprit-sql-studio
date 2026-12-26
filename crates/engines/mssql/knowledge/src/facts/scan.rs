//! SQL Server's facts in a host's scan, each by its name. The host checks the envelope of every one of them.

use super::{
    MssqlFact,
    snapshot::{FactIn, OwnSource, RequestIn, change_capture_has_originals, has_instance_resource_sources},
};
use crate::{
    agent_jobs::MssqlAgentJobsSnapshot,
    catalog::{
        database_properties::DatabasePropertiesRead,
        indexes::MssqlIndexedViewCatalog,
        projection::{MssqlIndexExt, MssqlTableExt},
    },
    labelled::AttachedRead,
    memory_failures::MemoryFailureSnapshot,
    native_failures::extended_events::MssqlExtendedEventsSnapshot,
    operations::{
        change_capture::history::RecordedChangeCaptureHistories,
        full_text_populations::MSSQL_FULL_TEXT_POPULATIONS_SOURCE, table_memory::MSSQL_TABLE_MEMORY_SOURCE,
        transactions::CleanupSnapshot,
    },
    plan_cache::{grants::StatementGrantSnapshot, runtime::read::CachedRuntimeRead},
    plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
    query_store::compilation::{baseline::CompilationBaseline, capture::CompilationSnapshot},
    request_work::{
        compiler::snapshot::CompilerAdmissionSnapshot, memory::RequestMemorySnapshot, page_waits::PageWaitSnapshot,
        task_space::TaskSpaceSnapshot,
    },
    resources::{
        instance::{INSTANCE_RESOURCES_SOURCE, InstanceResourceRead},
        log_rates::ConfiguredLogRateRead,
        managed_instance::MssqlManagedInstanceResourceSample,
        numa_nodes::MSSQL_CPU_NODES_SOURCE,
        space::read::StorageRead,
    },
    snapshot_facts::MssqlSnapshotFacts,
};
use culprit_model::{MeasurementScope, Result, ScanReference, SourceOutcome, coverage::sources::INDEXES};
use culprit_mssql_portable::{
    capture::{LabelledSection, MssqlChangeCaptureFamily},
    reports::page_reads::PageServerReadSummary,
};
use culprit_protocol::{
    capture_history::{OperationalReceipt, RecordedRead, SavedCapture},
    captured_snapshot::CapturedSnapshotRead,
    own_rows::{HostRow, Lends},
    own_scan::{HostScan, LendsCatalog, LendsPlans, Place, RowOf, SavedReads, ScanFacts, ScanMeasures},
    settings::SettingObservation,
};

/// The host's scan, as SQL Server sees it.
pub trait OwnScan:
    HostScan<Source: OwnSource>
    + ScanFacts<FactIn<RowOf<Self>>>
    + ScanMeasures
    + Lends<MssqlSnapshotFacts>
    + LendsCatalog<MssqlTableExt, MssqlIndexExt>
    + LendsPlans<PageServerReadSummary>
{
}

impl<Scan> OwnScan for Scan where
    Scan: HostScan<Source: OwnSource>
        + ScanFacts<FactIn<RowOf<Scan>>>
        + ScanMeasures
        + Lends<MssqlSnapshotFacts>
        + LendsCatalog<MssqlTableExt, MssqlIndexExt>
        + LendsPlans<PageServerReadSummary>
{
}

pub(crate) type SourceOf<Scan> = <Scan as HostScan>::Source;
pub(crate) type RequestOf<Scan> = RequestIn<RowOf<Scan>>;
/// A saved capture with the rows of this scan's host.
pub type ReadIn<Scan> = CapturedSnapshotRead<SourceOf<Scan>, RowOf<Scan>>;
pub(crate) type SavedIn<Scan, Row = RowOf<Scan>> = RecordedRead<CapturedSnapshotRead<SourceOf<Scan>, Row>>;

culprit_protocol::scan_places! {
    MssqlFact in OwnScan;
    IndexedViews(MssqlIndexedViewCatalog) => indexed_views,
        edit indexed_views_mut, set set_indexed_views(Box<MssqlIndexedViewCatalog>);
    ManagedInstanceResources(SavedIn<Scan, MssqlManagedInstanceResourceSample>) => managed_instance_resources,
        set set_managed_instance_resources(Box<SavedIn<Scan, MssqlManagedInstanceResourceSample>>);
    PoolSettings(SavedIn<Scan, SettingObservation>) => pool_settings,
        set set_pool_settings(Box<SavedIn<Scan, SettingObservation>>);
    CachedRuntime(CachedRuntimeRead<SourceOf<Scan>, RowOf<Scan>>) => cached_runtime,
        edit cached_runtime_mut, set set_cached_runtime(Box<CachedRuntimeRead<SourceOf<Scan>, RowOf<Scan>>>);
    ChangeCapture(RecordedChangeCaptureHistories<ReadIn<Scan>>) => change_capture;
    QueryCompilation(CompilationSnapshot<RowOf<Scan>>) => query_compilation,
        edit query_compilation_mut, set set_query_compilation(CompilationSnapshot<RowOf<Scan>>);
    ExtendedEvents(MssqlExtendedEventsSnapshot) at Place::Failures => extended_events,
        set set_extended_events(MssqlExtendedEventsSnapshot);
    MemoryFailures(MemoryFailureSnapshot) => memory_failures, set set_memory_failures(MemoryFailureSnapshot);
    Storage(StorageRead) => storage_read, edit storage_read_mut, set set_storage_read(Box<StorageRead>);
    DatabasePropertiesRead(DatabasePropertiesRead) => database_properties,
        set set_database_properties(Box<DatabasePropertiesRead>);
    PageWaits(PageWaitSnapshot<RequestOf<Scan>>) => page_waits,
        edit page_waits_mut, set set_page_waits(PageWaitSnapshot<RequestOf<Scan>>);
    TaskSpaceRead(TaskSpaceSnapshot<RequestOf<Scan>>) => task_space,
        edit task_space_mut, set set_task_space(TaskSpaceSnapshot<RequestOf<Scan>>);
    CompilerAdmission(CompilerAdmissionSnapshot<RowOf<Scan>>) => compiler_admission,
        set set_compiler_admission(CompilerAdmissionSnapshot<RowOf<Scan>>);
    DatabasePerformanceCounters(SavedIn<Scan>) => database_performance_counters,
        edit database_performance_counters_mut, set set_database_performance_counters(SavedIn<Scan>);
    RequestMemory(RequestMemorySnapshot<RequestOf<Scan>>) => request_memory,
        edit request_memory_mut, set set_request_memory(RequestMemorySnapshot<RequestOf<Scan>>);
    InstanceResourcesRead(InstanceResourceRead) => instance_resources,
        set set_instance_resources(Box<InstanceResourceRead>);
    ConfiguredLogRatesRead(ConfiguredLogRateRead) => configured_log_rates,
        set set_configured_log_rates(Box<ConfiguredLogRateRead>);
}

/// How the original reads of the cached statements ended, also those that brought no admitted counters.
pub fn cached_runtime_sources(sources: &[SourceOutcome]) -> impl Iterator<Item = &SourceOutcome> {
    sources.iter().filter(|source| source.source == CACHED_RUNTIME_READ_SOURCE)
}

/// Does a missing instance section leave any original inputs or coverage unexplained?
pub fn has_instance_resource_inputs<Scan: OwnScan>(scan: &Scan, sources: &[SourceOutcome]) -> bool {
    let has_cpu_originals = scan.facts().any(|fact| matches!(fact, MssqlFact::ProcessCpuOriginal(_)));
    has_instance_resource_sources(has_cpu_originals, instance_resources(scan).is_some(), sources)
}

fn is_section<Request, Source, Row>(section: LabelledSection) -> impl Fn(&MssqlFact<Request, Source, Row>) -> bool {
    move |fact| matches!(fact, MssqlFact::Section { section: owner, .. } if *owner == section)
}

pub fn saved_section<Scan: OwnScan>(scan: &Scan, section: LabelledSection) -> Option<&ReadIn<Scan>> {
    match scan.place(Place::Own(&is_section(section))).ok()?? {
        MssqlFact::Section { read, .. } => Some(read),
        _ => None,
    }
}

/// Does the scan carry a saved read of this section? Two of them are refused.
pub fn has_saved_section<Scan: OwnScan>(scan: &Scan, section: LabelledSection) -> Result<bool> {
    Ok(scan.place(Place::Own(&is_section(section)))?.is_some())
}

pub fn saved_section_mut<Scan: OwnScan>(scan: &mut Scan, section: LabelledSection) -> Option<&mut ReadIn<Scan>> {
    match scan.place_mut(Place::Own(&is_section(section))).ok()?? {
        MssqlFact::Section { read, .. } => Some(read),
        _ => None,
    }
}

pub fn set_saved_section<Scan: OwnScan>(
    scan: &mut Scan,
    section: LabelledSection,
    read: Option<Box<ReadIn<Scan>>>,
) -> Result<()> {
    scan.fill(Place::Own(&is_section(section)), read.map(|read| MssqlFact::Section { section, read }))
}

/// The saved read of a section of labels and values that the scan carries.
pub fn attached_section<Scan: OwnScan>(
    scan: &Scan,
    section: LabelledSection,
) -> Option<AttachedRead<'_, SourceOf<Scan>, RowOf<Scan>>> {
    let in_section = |fact: &FactIn<RowOf<Scan>>| fact.attached_section().is_some_and(|(owner, _)| owner == section);
    scan.place(Place::Own(&in_section)).ok()??.attached_section().map(|(_, read)| read)
}

/// The kinds of saved reads that a scan can have several of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SavedOriginals {
    IndexedViews,
    IndexConfigurations,
    TableMemory,
    FullTextPopulations,
    NumaNodes,
    ProcessCpu,
}

/// SQL Server's facts with a host's types, and the whole captures that they hold.
type Originals<Row> = SavedReads<FactIn<Row>, CaptureOf<Row>>;
/// A whole capture with the rows of one host.
type CaptureOf<Row> = CapturedSnapshotRead<<Row as HostRow>::Source, Row>;

impl SavedOriginals {
    fn of<Row: HostRow>(self) -> Originals<Row> {
        use MeasurementScope::{Database, Server};
        macro_rules! held_by {
            ($kind:ident, $source:expr, $scope:expr) => {
                SavedReads {
                    source: $source,
                    scope: $scope,
                    lend: |fact| if let MssqlFact::$kind(read) = fact { Some(read) } else { None },
                    hold: MssqlFact::$kind,
                }
            };
        }
        match self {
            Self::IndexedViews => held_by!(IndexedViewOriginal, INDEXES, Database),
            Self::IndexConfigurations => held_by!(IndexConfiguration, INDEXES, Database),
            Self::TableMemory => held_by!(TableMemory, MSSQL_TABLE_MEMORY_SOURCE, Database),
            Self::FullTextPopulations => held_by!(FullTextPopulation, MSSQL_FULL_TEXT_POPULATIONS_SOURCE, Database),
            Self::NumaNodes => held_by!(NumaNodes, MSSQL_CPU_NODES_SOURCE, Server),
            Self::ProcessCpu => held_by!(ProcessCpuOriginal, INSTANCE_RESOURCES_SOURCE, Server),
        }
    }

    pub fn iter<Scan: OwnScan>(self, scan: &Scan) -> impl Iterator<Item = &SavedIn<Scan>>
    where
        ReadIn<Scan>: SavedCapture,
    {
        self.of::<RowOf<Scan>>().iter(scan)
    }

    pub fn append<Row, Scan>(self, scan: &mut Scan, read: Box<CaptureOf<Row>>) -> Result<()>
    where
        Row: HostRow,
        Scan: ScanFacts<FactIn<Row>>,
        CaptureOf<Row>: SavedCapture,
    {
        self.of::<Row>().append(scan, read)
    }
}

// The fixtures of a replay also have withdrawn reads, contradictory copies and more reads than a scan takes.
#[cfg(any(test, feature = "native-test-support"))]
impl SavedOriginals {
    pub fn copies<Scan: OwnScan>(self, scan: &Scan) -> Vec<SavedIn<Scan>>
    where
        ReadIn<Scan>: SavedCapture + Clone,
    {
        self.iter(scan).cloned().collect()
    }

    pub fn replace_for_test<Scan: OwnScan>(self, scan: &mut Scan, records: Vec<SavedIn<Scan>>) {
        let kind = self.of::<RowOf<Scan>>();
        scan.remove(&|fact| (kind.lend)(fact).is_some());
        for record in records {
            scan.add(kind.source, kind.scope, (kind.hold)(record));
        }
    }
}

pub fn change_capture_originals<Scan: OwnScan>(scan: &Scan, family: MssqlChangeCaptureFamily) -> &[SavedIn<Scan>] {
    change_capture(scan).map_or(&[], |histories| histories.originals(family))
}

pub fn set_change_capture<Row: HostRow, Scan: ScanFacts<FactIn<Row>>>(
    scan: &mut Scan,
    value: RecordedChangeCaptureHistories<CaptureOf<Row>>,
) -> Result<()> {
    let originals = |family| value.originals(family).len();
    let non_empty = change_capture_has_originals(
        originals(MssqlChangeCaptureFamily::Cdc),
        originals(MssqlChangeCaptureFamily::ChangeFeed),
    );
    scan.fill(
        culprit_protocol::scan_places!(@place MssqlFact ChangeCapture),
        non_empty.then(|| MssqlFact::ChangeCapture(Box::new(value))),
    )
}

pub fn append_change_capture<Row, Scan>(
    scan: &mut Scan,
    family: MssqlChangeCaptureFamily,
    read: Box<CaptureOf<Row>>,
) -> Result<()>
where
    Row: HostRow,
    Scan: ScanFacts<FactIn<Row>>,
    CaptureOf<Row>: OperationalReceipt<NativeDataset: From<crate::dataset::MssqlDataset> + PartialEq>,
{
    if let Some(MssqlFact::ChangeCapture(histories)) =
        scan.place_mut(culprit_protocol::scan_places!(@place MssqlFact ChangeCapture))?
    {
        return histories.append(family, read);
    }
    let mut histories = RecordedChangeCaptureHistories::default();
    histories.append(family, read)?;
    set_change_capture(scan, histories)
}

pub fn agent_jobs<Scan: OwnScan>(scan: &Scan) -> Option<(&MssqlAgentJobsSnapshot<RowOf<Scan>>, bool)> {
    match scan.place(Place::Jobs).ok()?? {
        MssqlFact::AgentJobs { snapshot, read_complete } => Some((snapshot, *read_complete)),
        _ => None,
    }
}

pub fn set_agent_jobs<Scan: OwnScan>(
    scan: &mut Scan,
    value: Option<(Box<MssqlAgentJobsSnapshot<RowOf<Scan>>>, bool)>,
) -> Result<()> {
    scan.fill(Place::Jobs, value.map(|(snapshot, read_complete)| MssqlFact::AgentJobs { snapshot, read_complete }))
}

pub fn cleanups<Scan: OwnScan>(scan: &Scan) -> impl Iterator<Item = &CleanupSnapshot<RowOf<Scan>>> {
    scan.facts().filter_map(|fact| match fact {
        MssqlFact::Cleanup(read) => Some(read.as_ref()),
        _ => None,
    })
}

pub fn set_cleanups<Scan: OwnScan>(scan: &mut Scan, values: Vec<CleanupSnapshot<RowOf<Scan>>>) {
    scan.remove(&|fact| matches!(fact, MssqlFact::Cleanup(_)));
    for value in values {
        let source = value.source.clone();
        scan.add(&source, MeasurementScope::Database, MssqlFact::Cleanup(Box::new(value)));
    }
}

/// The reads of what the cached statements reserved and used. A scan can have several, each with its own clock and rows.
pub fn statement_grants<Scan: OwnScan>(scan: &Scan) -> impl Iterator<Item = &StatementGrantSnapshot<SourceOf<Scan>>> {
    scan.facts().filter_map(|fact| match fact {
        MssqlFact::StatementGrants(read) => Some(read.as_ref()),
        _ => None,
    })
}

#[cfg(any(test, feature = "native-test-support"))]
pub fn edit_statement_grants<Scan>(scan: &mut Scan, edit: impl FnOnce(&mut Vec<StatementGrantSnapshot<SourceOf<Scan>>>))
where
    Scan: OwnScan<Source: Clone>,
{
    use crate::read_sources::activity::STATEMENT_GRANTS;

    let mut reads = statement_grants(scan).cloned().collect();
    edit(&mut reads);
    scan.remove(&|fact| matches!(fact, MssqlFact::StatementGrants(_)));
    for read in reads {
        scan.add(STATEMENT_GRANTS.id, MeasurementScope::Database, MssqlFact::StatementGrants(Box::new(read)));
    }
}

/// The compilations that a later scan compares its own with. They cover each query as a whole, so they come from one
/// original read and never from the sum of what several reads selected.
pub fn compilation_baseline(
    scan: &impl OwnScan,
    sources: &[SourceOutcome],
    reference: ScanReference,
) -> Option<CompilationBaseline> {
    let database = reference.database.as_ref()?;
    let read = query_compilation(scan).filter(|read| read.is_valid_for_database(database))?;
    let state = sources.iter().find(|source| *source.source == *read.source).map(|source| source.state);
    read.baseline(state, reference).ok()
}
