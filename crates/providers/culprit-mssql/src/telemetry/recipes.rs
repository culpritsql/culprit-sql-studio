//! One source-owned catalog drives both declarations and native construction. A declaration is not live
//! availability or a production cost qualification, and no constructor performs native work.
use super::*;
use culprit_core::telemetry::*;

type OpenSource = fn(Arc<Pool>, &CollectionRequest, String, u16) -> Result<Box<dyn TelemetrySource>>;
type BoundBudget = fn(&CollectionBudget) -> CollectionBudget;

struct Registration {
    id: &'static str,
    version: u32,
    purpose: RecipePurpose,
    selector: RecipeSelector,
    subjects: &'static [RecipeSubject],
    editions: &'static [i64],
    budget: BoundBudget,
    open: OpenSource,
}
impl Registration {
    const fn database(id: &'static str, selector: RecipeSelector, open: OpenSource) -> Self {
        Self {
            id,
            version: 1,
            purpose: RecipePurpose::Investigation,
            selector,
            subjects: &[RecipeSubject::Database],
            editions: &[],
            budget: Clone::clone,
            open,
        }
    }
    const fn baseline(mut self) -> Self {
        self.purpose = RecipePurpose::Baseline;
        self
    }
    const fn version(mut self, version: u32) -> Self {
        self.version = version;
        self
    }
    const fn shared(mut self, subjects: &'static [RecipeSubject]) -> Self {
        self.subjects = subjects;
        self
    }
    const fn bounded(mut self, budget: BoundBudget) -> Self {
        self.budget = budget;
        self
    }
    const fn on_editions(mut self, editions: &'static [i64]) -> Self {
        self.editions = editions;
        self
    }
    fn descriptor(&self) -> RecipeDescriptor {
        let budget = self.native_budget();
        RecipeDescriptor {
            id: self.id.into(),
            version: self.version,
            purpose: self.purpose,
            selector: self.selector.clone(),
            subjects: self.subjects.to_vec(),
            admission: crate::builtin_safety::policy(self.id, self.version, self.selector.clone(), &budget)
                .map(|policy| RecipeAdmission::BuiltinSafety(Box::new(policy)))
                .unwrap_or(RecipeAdmission::Unqualified),
            budget,
        }
    }
    fn native_budget(&self) -> CollectionBudget {
        (self.budget)(&CollectionBudget::upper_limits())
    }
    fn accepts(&self, request: &CollectionRequest) -> bool {
        let provider_matches = match &request.subject {
            CollectionSubject::Database => true,
            CollectionSubject::ConfiguredConnection { .. } => false,
            CollectionSubject::Shared { resource } => resource.engine == culprit_core::Engine::Mssql,
        };
        provider_matches
            && self.selector.matches(request)
            && self.subjects.iter().any(|subject| subject.accepts(&request.subject))
    }
    fn bounded_request(&self, request: &CollectionRequest) -> CollectionRequest {
        let mut request = request.clone();
        request.budget = request.budget.intersection(&self.native_budget());
        request
    }
}

macro_rules! streamed {
    ($id:literal, $dataset:ident, $recipe:path) => {
        Registration::database(
            $id,
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::$dataset)),
            |pool, request, host, port| {
                Ok(Box::new(streamed::StreamedSnapshot::new(pool, request, host, port, $recipe)?))
            },
        )
    };
}
macro_rules! state {
    ($id:literal, $dataset:ident) => {
        Registration::database(
            $id,
            RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::$dataset)),
            |pool, request, host, port| Ok(Box::new(state::StateSource::new(pool, request, host, port)?)),
        )
    };
}

const REGISTRATIONS: &[Registration] = &[
    Registration::database(
        "mssql.readable-secondary-recovery",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::ReadableSecondaryRecovery)),
        readable_secondary_recovery::source,
    )
    .on_editions(&[3])
    .bounded(readable_secondary_recovery::bounded_budget),
    Registration::database(
        "mssql.current-execution-profile",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::CurrentExecutionProfile)),
        |pool, request, host, port| {
            Ok(Box::new(current_execution_profile::CurrentExecutionProfileSource::new(pool, request, host, port)?))
        },
    )
    .version(3)
    .on_editions(&[2, 3, 4, 5, 8])
    .bounded(current_execution_profile::bounded_budget),
    Registration::database(
        "mssql.worker-starvation",
        RecipeSelector::SourceRead(SourceReadQuestion::WorkerStarvation),
        |pool, request, host, port| {
            Ok(Box::new(worker_starvation::WorkerStarvationSource::new(pool, request, host, port)?))
        },
    )
    .shared(&[
        RecipeSubject::Database,
        RecipeSubject::Shared(SharedResourceKind::Instance),
        RecipeSubject::Shared(SharedResourceKind::Node),
    ])
    .on_editions(&[2, 3, 4, 5, 8])
    .bounded(worker_starvation::bounded_budget),
    state!("mssql.database-performance-counters", DatabasePerformanceCounters)
        .on_editions(&[2, 3, 4])
        .bounded(state::local_point_budget)
        .version(3),
    state!("mssql.suspect-pages", SuspectPages).on_editions(&[2, 3, 4]).bounded(state::local_point_budget).version(3),
    Registration::database(
        "mssql.agent-jobs",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Jobs)),
        crate::jobs::source,
    )
    .shared(&[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)])
    .bounded(crate::jobs::collection_budget)
    .version(2),
    streamed!(
        "mssql.hyperscale-log-components",
        HyperscaleLogComponents,
        hyperscale_log_components::HyperscaleLogComponents
    )
    .bounded(hyperscale_log_components::bounded_budget)
    .on_editions(&[5])
    .version(4),
    Registration::database(
        "mssql.query-history",
        RecipeSelector::Collection(TelemetryCollection::QueryHistory),
        |pool, request, host, port| Ok(Box::new(Source::new(pool, request, host, port)?)),
    )
    .baseline()
    .version(8),
    Registration::database(
        "mssql.resource-history",
        RecipeSelector::Collection(TelemetryCollection::ResourceHistory),
        |pool, request, host, port| Ok(Box::new(resources::ResourceSource::new(pool, request, host, port)?)),
    )
    .baseline()
    .version(4),
    Registration::database(
        "mssql.managed-instance-resource-history",
        RecipeSelector::Collection(TelemetryCollection::ResourceHistory),
        |pool, request, _, _| Ok(Box::new(resources::ManagedInstanceResourceSource::new(pool, request)?)),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(&[crate::probe::ENGINE_EDITION_MANAGED_INSTANCE])
    .bounded(resources::managed_instance_budget),
    Registration::database(
        "mssql.pool-resource-history",
        RecipeSelector::Collection(TelemetryCollection::ResourceHistory),
        |pool, request, _, _| resources::pool_source(pool, request),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Pool)])
    .baseline()
    .version(2),
    Registration::database(
        "mssql.deadlock-history",
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory),
        |pool, request, host, port| Ok(Box::new(events::EventSource::new(pool, request, host, port)?)),
    )
    .bounded(events::database_budget)
    .baseline()
    .version(3),
    Registration::database(
        "mssql.system-health-deadlocks",
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory),
        |pool, request, host, port| Ok(Box::new(events::EventSource::new(pool, request, host, port)?)),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(crate::instance::SUPPORTED_EDITIONS)
    .bounded(events::shared_budget)
    .baseline()
    .version(3),
    Registration::database(
        "mssql.activity",
        RecipeSelector::Collection(TelemetryCollection::Activity),
        |pool, request, host, port| Ok(Box::new(activity::ActivitySource::new(pool, request, host, port)?)),
    )
    .bounded(activity::bounded_budget)
    .baseline()
    .version(8),
    Registration::database(
        "mssql.instance-activity",
        RecipeSelector::Collection(TelemetryCollection::Activity),
        |pool, request, host, port| Ok(Box::new(activity::ActivitySource::new(pool, request, host, port)?)),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(crate::instance::SUPPORTED_EDITIONS)
    .bounded(activity::bounded_budget)
    .baseline(),
    Registration::database("mssql.blocking", RecipeSelector::Focused(FocusedRecipeKind::Blocking), blocking::source)
        .on_editions(&[3])
        .bounded(blocking::bounded_budget)
        .version(3),
    Registration::database(
        "mssql.page-wait-targets",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::PageWaitTargets)),
        |pool, request, host, port| Ok(Box::new(page_waits::PageWaitSource::new(pool, request, host, port)?)),
    )
    .bounded(page_waits::bounded_budget)
    .version(4),
    Registration::database(
        "mssql.page-wait-tasks",
        RecipeSelector::Focused(FocusedRecipeKind::PageWaitTasks),
        |pool, request, host, port| Ok(Box::new(page_waits::PageWaitSource::new(pool, request, host, port)?)),
    )
    .bounded(page_waits::bounded_budget)
    .version(5),
    Registration::database(
        "mssql.shared-tempdb-page-wait-targets",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::PageWaitTargets)),
        |pool, request, host, port| Ok(Box::new(page_waits::PageWaitSource::new(pool, request, host, port)?)),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .bounded(page_waits::bounded_budget)
    .version(5),
    Registration::database(
        "mssql.focused-page-wait",
        RecipeSelector::Focused(FocusedRecipeKind::PageWait),
        |pool, request, host, port| Ok(Box::new(page_waits::PageWaitSource::new(pool, request, host, port)?)),
    )
    .bounded(page_waits::focused_budget)
    .version(4),
    Registration::database(
        "mssql.focused-page-task-holders",
        RecipeSelector::Focused(FocusedRecipeKind::PageTaskHolders),
        |pool, request, host, port| Ok(Box::new(page_waits::PageWaitSource::new(pool, request, host, port)?)),
    )
    .bounded(page_waits::holder_budget)
    .version(4),
    Registration::database(
        "mssql.focused-page-wait-writers",
        RecipeSelector::Focused(FocusedRecipeKind::PageWaitWriters),
        |pool, request, host, port| Ok(Box::new(page_waits::PageWaitSource::new(pool, request, host, port)?)),
    )
    .bounded(page_waits::writer_budget)
    .version(5),
    Registration::database(
        "mssql.focused-shared-tempdb-page-wait",
        RecipeSelector::Focused(FocusedRecipeKind::PageWait),
        |pool, request, host, port| Ok(Box::new(page_waits::PageWaitSource::new(pool, request, host, port)?)),
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .bounded(page_waits::focused_budget)
    .version(5),
    Registration::database(
        "mssql.focused-compiler-admission",
        RecipeSelector::Focused(FocusedRecipeKind::CompilationAdmission),
        |pool, request, host, port| {
            Ok(Box::new(compiler_admission::CompilerAdmissionSource::new(pool, request, host, port)?))
        },
    )
    .bounded(compiler_admission::focused_budget)
    .version(4),
    Registration::database(
        "mssql.focused-shared-compiler-admission",
        RecipeSelector::Focused(FocusedRecipeKind::CompilationAdmission),
        |pool, request, host, port| {
            Ok(Box::new(compiler_admission::CompilerAdmissionSource::new(pool, request, host, port)?))
        },
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .bounded(compiler_admission::focused_budget)
    .version(4),
    Registration::database(
        "mssql.current-request-memory",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::CurrentRequestMemory)),
        |pool, request, host, port| Ok(Box::new(request_memory::MemorySource::new(pool, request, host, port)?)),
    )
    .bounded(request_memory::bounded_budget)
    .version(7),
    Registration::database(
        "mssql.current-request-work",
        RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork),
        |pool, request, host, port| Ok(Box::new(current_request_work::Source::new(pool, request, host, port)?)),
    )
    .bounded(current_request_work::bounded_budget)
    .version(2),
    Registration::database(
        "mssql.focused-request-memory",
        RecipeSelector::Focused(FocusedRecipeKind::RequestMemory),
        |pool, request, host, port| Ok(Box::new(request_memory::MemorySource::new(pool, request, host, port)?)),
    )
    .bounded(request_memory::bounded_budget)
    .version(7),
    Registration::database(
        "mssql.cache-entry-memory",
        RecipeSelector::Focused(FocusedRecipeKind::CacheEntryMemory),
        |pool, request, host, port| {
            Ok(Box::new(cache_entry_memory::CacheEntryMemorySource::new(pool, request, host, port)?))
        },
    )
    .bounded(cache_entry_memory::bounded_budget)
    .version(3),
    Registration::database(
        "mssql.task-space",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::TaskSpace)),
        |pool, request, host, port| Ok(Box::new(task_space::TaskSpaceSource::new(pool, request, host, port)?)),
    )
    .bounded(task_space::bounded_budget)
    .version(6),
    Registration::database(
        "mssql.cleanup",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Cleanup)),
        |pool, request, host, port| Ok(Box::new(cleanup::CleanupSource::new(pool, request, host, port)?)),
    )
    .bounded(cleanup::bounded_budget)
    .on_editions(&[2, 3, 4, 5, 8])
    .baseline()
    .version(5),
    Registration::database(
        "mssql.table-memory",
        RecipeSelector::Focused(FocusedRecipeKind::TableMemory),
        |pool, request, host, port| Ok(Box::new(table_memory::TableMemorySource::new(pool, request, host, port)?)),
    )
    .bounded(table_memory::bounded_budget)
    .version(2),
    Registration::database(
        "mssql.columnstore-rowgroups",
        RecipeSelector::Focused(FocusedRecipeKind::ColumnstoreRowgroups),
        |pool, request, host, port| {
            Ok(Box::new(columnstore_rowgroups::RowgroupSource::new(pool, request, host, port)?))
        },
    )
    .bounded(columnstore_rowgroups::bounded_budget)
    .version(3),
    Registration::database(
        "mssql.full-text-populations",
        RecipeSelector::Focused(FocusedRecipeKind::FullTextPopulations),
        |pool, request, host, port| {
            Ok(Box::new(full_text_populations::FullTextPopulationSource::new(pool, request, host, port)?))
        },
    )
    .bounded(full_text_populations::bounded_budget)
    .version(2),
    Registration::database(
        "mssql.cdc",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Cdc)),
        |pool, request, host, port| Ok(Box::new(change_capture::ChangeCaptureSource::new(pool, request, host, port)?)),
    )
    .bounded(change_capture::bounded_budget)
    .version(3),
    Registration::database(
        "mssql.change-feed",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::ChangeFeed)),
        |pool, request, host, port| Ok(Box::new(change_capture::ChangeCaptureSource::new(pool, request, host, port)?)),
    )
    .bounded(change_capture::bounded_budget)
    .version(2),
    Registration::database(
        "mssql.backup-history",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::BackupHistory)),
        |pool, request, host, port| Ok(Box::new(backup_history::BackupHistorySource::new(pool, request, host, port)?)),
    )
    .bounded(backup_history::bounded_budget)
    .on_editions(&[2, 3, 4, 5, 8])
    .version(3),
    state!("mssql.operational", Operational)
        .bounded(state::operational_budget)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .version(13),
    state!("mssql.process-cpu", ProcessCpu)
        .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
        .on_editions(&[2, 3, 4])
        .bounded(state::process_cpu_budget),
    state!("mssql.numa-nodes", NumaNodes)
        .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
        .on_editions(crate::instance::SUPPORTED_EDITIONS)
        .bounded(state::numa_nodes_budget),
    state!("mssql.pool-operational", Operational)
        .baseline()
        .shared(&[RecipeSubject::Shared(SharedResourceKind::Pool)])
        .on_editions(&[crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE])
        .bounded(state::pool_operational_budget)
        .version(2),
    state!("mssql.shared-operational", Operational)
        .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
        .bounded(state::operational_budget)
        .baseline()
        .version(13),
    state!("mssql.memory-failures", MemoryFailures)
        .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance), RecipeSubject::Shared(SharedResourceKind::Pool)])
        .bounded(state::memory_failure_budget)
        .on_editions(&[crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE, crate::probe::ENGINE_EDITION_MANAGED_INSTANCE])
        .baseline()
        .version(3),
    Registration::database(
        "mssql.native-failures",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures)),
        crate::native_failures::source,
    )
    .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
    .on_editions(crate::instance::SUPPORTED_EDITIONS)
    .bounded(crate::native_failures::collection_budget),
    Registration::database(
        "mssql.database-native-failures",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::NativeFailures)),
        crate::native_failures::source,
    )
    .on_editions(&[crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE])
    .bounded(crate::native_failures::collection_budget),
    state!("mssql.plan-cache-summary", PlanCacheSummary).baseline().version(2),
    state!("mssql.missing-indexes", MissingIndexes)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .bounded(streamed::catalog_budget)
        .version(3),
    state!("mssql.tuning", Tuning).bounded(state::tuning_budget).version(4),
    state!("mssql.pool-wait-counters", WaitCounters)
        .shared(&[RecipeSubject::Shared(SharedResourceKind::Pool)])
        .on_editions(&[crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE])
        .bounded(state::pool_current_budget),
    state!("mssql.wait-counters", WaitCounters)
        .on_editions(&[crate::probe::ENGINE_EDITION_AZURE_SQL_DATABASE])
        .bounded(state::wait_counter_budget)
        .baseline()
        .version(3),
    state!("mssql.instance-wait-counters", WaitCounters)
        .shared(&[RecipeSubject::Shared(SharedResourceKind::Instance)])
        .on_editions(crate::instance::SUPPORTED_EDITIONS)
        .bounded(state::wait_counter_budget)
        .baseline()
        .version(2),
    Registration::database(
        "mssql.replication",
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Replication)),
        |pool, request, host, port| Ok(Box::new(replication::ReplicationSource::new(pool, request, host, port)?)),
    )
    .bounded(replication::bounded_budget)
    .baseline()
    .version(4),
    state!("mssql.settings", Settings).bounded(state::settings_budget).baseline().version(8),
    Registration::database(
        "mssql.resource-pool-settings",
        culprit_core::facts::MssqlFact::resource_pool_settings_selector(),
        |pool, request, host, port| Ok(Box::new(state::StateSource::new(pool, request, host, port)?)),
    )
    .shared(&[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Pool)])
    .on_editions(&[5])
    .bounded(state::pool_settings_budget),
    streamed!("mssql.statement-grants", StatementGrants, grants::Grants).version(3),
    streamed!("mssql.index-operations", IndexOperations, index_operations::IndexOperations)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .bounded(streamed::catalog_budget)
        .version(3),
    streamed!("mssql.tables", Tables, tables::Tables)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .bounded(streamed::catalog_budget)
        .version(9),
    streamed!("mssql.foreign-keys", ForeignKeys, foreign_keys::ForeignKeys)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .bounded(streamed::catalog_budget)
        .version(3),
    streamed!("mssql.columns", Columns, columns::Columns)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .bounded(streamed::catalog_budget)
        .version(3),
    streamed!("mssql.statistics", Statistics, statistics::Statistics)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .bounded(streamed::catalog_budget)
        .version(3),
    streamed!("mssql.indexes", Indexes, indexes::Indexes)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .bounded(streamed::catalog_budget)
        .version(6),
    streamed!("mssql.check-constraints", CheckConstraints, check_constraints::CheckConstraints)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .bounded(streamed::catalog_budget)
        .version(3),
    streamed!("mssql.query-compilation", QueryCompilation, compilation::QueryCompilation)
        .bounded(compilation::bounded_budget)
        .version(6),
    streamed!("mssql.cached-runtime", CachedRuntime, cached_runtime::CachedRuntime).version(4),
    streamed!("mssql.objects", Objects, objects::Objects)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .bounded(streamed::catalog_budget)
        .version(3),
    streamed!("mssql.triggers", Triggers, triggers::Triggers)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .bounded(streamed::catalog_budget)
        .version(3),
    streamed!("mssql.partitions", Partitions, partitions::Partitions)
        .baseline()
        .on_editions(&[2, 3, 4, 5, 8])
        .bounded(streamed::catalog_budget)
        .version(3),
    streamed!("mssql.cached-definitions", CachedDefinitions, cached_definitions::CachedDefinitions).version(7),
    streamed!("mssql.retained-plans", RetainedPlans, retained_definitions::RetainedPlans)
        .version(9)
        .bounded(retained_definitions::bounded_budget),
];

pub(super) fn declarations() -> Vec<RecipeDescriptor> {
    REGISTRATIONS.iter().map(Registration::descriptor).collect()
}

pub(super) fn profile_selectors() -> Vec<RecipeSelector> {
    vec![
        RecipeSelector::Collection(TelemetryCollection::Activity),
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory),
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Cleanup)),
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::MemoryFailures)),
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Operational)),
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Settings)),
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::WaitCounters)),
    ]
}

/// Discovery has already observed the native platform. Derive its routes from the same registrations without
/// equating this platform filter with live permissions, retained evidence or production work qualification.
pub(super) fn collections_for(resource: &SharedResourceIdentity, edition: i64) -> Vec<TelemetryCollection> {
    let subject = CollectionSubject::Shared { resource: resource.clone() };
    let mut collections = Vec::new();
    for registration in REGISTRATIONS {
        if registration.subjects.iter().any(|kind| kind.accepts(&subject))
            && (registration.editions.is_empty() || registration.editions.contains(&edition))
        {
            let collection = match &registration.selector {
                RecipeSelector::Collection(collection) => *collection,
                RecipeSelector::Source { collection, .. } => *collection,
                _ => continue,
            };
            if !collections.contains(&collection) {
                collections.push(collection);
            }
        }
    }
    collections
}

pub(super) fn open(
    pool: Arc<Pool>,
    request: &CollectionRequest,
    host: String,
    port: u16,
) -> Result<Box<dyn TelemetrySource>> {
    request.validate()?;
    let recipe = REGISTRATIONS.iter().find(|recipe| recipe.accepts(request)).ok_or_else(|| {
        culprit_core::Error::new(culprit_core::ErrorCode::Unsupported, culprit_core::t!("collection.unsupported"))
    })?;
    let bounded = recipe.bounded_request(request);
    bounded.budget.validate()?;
    (recipe.open)(pool, &bounded, host, port)
}

#[cfg(test)]
mod tests;
