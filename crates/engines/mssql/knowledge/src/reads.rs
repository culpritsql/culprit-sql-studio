//! Every read that SQL Server declares, one row each.
//!
//! A new read is its own file with a `mod` line, and one row here. The file says what the read asks, what it costs, which
//! rights it needs, what is masked and what the server answered once ([`DeclaredRecipe`], [`DatasetRead`]). The row gives
//! the read its dataset and its fact. All other lists come from these rows: the datasets, the facts, the recipes, the
//! sources outside the archive, the types that the app gets, and the capture that the host opens.
//!
//! The form says how the rows arrive: all of them at one `point`, or `paged`. A dataset of `every_engine` has a form too, but
//! it was there before: tables, indexes, triggers. A `selected` read answers about one object that a request names, and the
//! request's name is a variant of [`MssqlFocusedRecipeKind`]. A read that fits no form is among the `own` ones. It declares
//! the same, but somebody has to write its capture and everything that its form would have given it ([`OwnRead`]).
mod declaration;
mod own;
mod paged;
mod point;
mod saved;
pub(crate) mod selected;

#[cfg(any(test, feature = "native-test-support"))]
pub use declaration::{
    Answers, CUSTOMER_VALUE, ONE_ROW_A_PAGE, RECORDED_DATABASE, Tried, WITHOUT_RIGHT, is_refusal, on_version,
    recorded_version, refused,
};
pub use declaration::{
    Asked, Cost, DatasetRead, DeclaredRecipe, Hidden, Lacking, Listed, MaskedText, NestedTexts, PartWithRights,
    Process, ReadId, ReadRow, Recipe, Repeats, Saved, Shared, Texts, WithoutRights,
};
pub use own::{Captures, CapturesOf, FillsDataset, OwnRead};
pub use paged::{PageOpening, Paged, PagedRead, PagesOfOneOwner};
pub use point::{Found, Point, PointRead, Proof, RowsFrame, one_statement};
pub use selected::{
    Answer, AskedAbout, Captured, ListedAbout, Original, Reported, Scope, Selected, SelectedFrame, SelectedRead,
    Target, original,
};

pub(crate) use declaration::AnyRow;
pub(crate) use saved::may_hold;
pub(crate) use selected::{AnyScope, is_of, lent};

use crate::capture_recipes::{CaptureRead, Selects};
use crate::dataset::{DatabaseAnalysis, DatasetFacts, LocalResourceRead, MssqlDataset};
use crate::facts::MssqlFact;
use crate::focused_recipe::MssqlFocusedRecipeKind;
use culprit_protocol::{
    DatasetFields, TelemetryStream,
    activity::{ActivityLock, RequestPoint, RequestSession},
    own_datasets::OwnDatasets,
    saved_scan::ScanUse,
    scan_sources::{ArchiveSources, contains_id},
};

/// Hands the table to the macro with this name.
///
/// A row is `Dataset = form read => Fact(row)`. Saved captures hold the names of the dataset and of the fact, so a published
/// one keeps both. For `every_engine`, the dataset is one of [`DatasetFields`]. A `selected` read also has the fact that holds
/// its request, and the scope that says what the server knew about the object. An `own` read can have more than one fact, or
/// none here if other engines have it too. If other reads fill its dataset as well, it's `shared` and names none.
macro_rules! every_read {
    ($take:ident) => {
        $take! {
            forms {
                MissingIndexes = point crate::catalog::reads::missing_indexes::MissingIndexes
                    => MssqlMissingIndex(crate::catalog::missing_indexes::MssqlMissingIndexSnapshot);
                IndexOperations = paged crate::catalog::reads::index_operations::IndexOperations
                    => MssqlIndexOperations(crate::catalog::index_operations::MssqlIndexOperations);
                StatementGrants = paged crate::plan_cache::reads::grants::StatementGrants
                    => MssqlStatementGrants(crate::plan_cache::grants::StatementGrantStatistics);
                MemoryFailures = point crate::memory_failures::reads::MemoryFailures
                    => MssqlOutOfMemory(crate::memory_failures::MssqlOutOfMemoryObservation);
                CachedRuntime = paged crate::plan_cache::reads::cached_runtime::CachedRuntime
                    => MssqlCachedRuntime(crate::plan_cache::runtime::CachedStatementRuntime);
            }
            every_engine {
                Tables = paged crate::catalog::reads::tables::Tables
                    => MssqlTable(crate::catalog::tables::MssqlTableSnapshot);
                ForeignKeys = paged crate::catalog::reads::foreign_keys::ForeignKeys
                    => MssqlForeignKey(crate::catalog::foreign_keys::MssqlForeignKey);
                Columns = paged crate::catalog::reads::columns::Columns
                    => MssqlColumn(crate::catalog::columns::MssqlColumnDefinition);
                Statistics = paged crate::catalog::reads::statistics::Statistics
                    => MssqlStatistics(crate::catalog::statistics::MssqlStatisticsSnapshot);
                Indexes = paged crate::catalog::reads::indexes::Indexes
                    => MssqlIndex(crate::catalog::indexes::MssqlIndexSnapshot);
                CheckConstraints = paged crate::catalog::check_constraints::reads::CheckConstraints
                    => MssqlCheckConstraint(crate::catalog::check_constraints::MssqlCheckConstraint);
                Objects = paged crate::catalog::objects::reads::Objects
                    => MssqlObject(crate::catalog::objects::MssqlCatalogObject);
                Triggers = paged crate::catalog::reads::triggers::Triggers
                    => MssqlDmlTrigger(crate::catalog::triggers::MssqlDmlTrigger);
                Partitions = paged crate::catalog::reads::partitions::Partitions
                    => MssqlPartitionBoundary(crate::catalog::partitions::MssqlPartitionBoundary);
            }
            selected {
                TableMemory = crate::catalog::reads::table_memory::TableMemory
                    => MssqlTableMemory(crate::operations::table_memory::MssqlTableMemory),
                    TableMemorySelection(culprit_mssql_portable::plan::MssqlObjectIdentity),
                    TableMemoryScope { metadata: Box<crate::operations::table_memory::MssqlTableMemoryMetadata> };
                ColumnstoreRowgroups = crate::catalog::reads::columnstore_rowgroups::ColumnstoreRowgroups
                    => MssqlColumnstoreRowgroup(crate::columnstore_rowgroups::MssqlColumnstoreRowgroup),
                    ColumnstoreRowgroupsSelection(culprit_mssql_portable::reports::columnstore::MssqlColumnstoreTarget),
                    ColumnstoreRowgroupsScope { index_type: u8 };
                FullTextPopulations = crate::catalog::reads::full_text_populations::FullTextPopulations
                    => MssqlFullTextPopulation(crate::operations::full_text_populations::MssqlFullTextPopulation),
                    FullTextPopulationsSelection(culprit_mssql_portable::reports::full_text::MssqlFullTextPopulationTarget),
                    FullTextPopulationsScope {
                        metadata: Box<culprit_mssql_portable::reports::full_text::MssqlFullTextPopulationMetadata>
                    };
            }
            own {
                BackupHistory = crate::backup_history::reads::BackupHistory
                    => MssqlBackupHistory(crate::backup_history::MssqlBackupHistoryObservation);
                CachedDefinitions = crate::plan_cache::reads::capture::cached_definitions::CachedDefinitions
                    => MssqlCachedDefinition(crate::plan_cache::definitions::MssqlCachedDefinition);
                WorkerStarvation = crate::activity::reads::held::worker_starvation::WorkerStarvation
                    => MssqlWorkerStarvation(crate::request_work::workers::MssqlWorkerStarvationPoint<Request>);
                CurrentExecutionProfile = crate::activity::reads::held::current_execution_profile::CurrentExecutionProfile
                    => MssqlCurrentExecutionProfile(crate::request_work::execution_profile::MssqlCurrentExecutionProfilePoint<
                        culprit_protocol::activity::ActivityRequestFocus<Request>
                    >);
                TaskSpace = crate::activity::reads::held::tempdb::TaskSpace
                    => TaskSpace(crate::request_work::task_space::TaskSpaceObservation<Request>);
                CacheEntryMemory = crate::plan_cache::reads::cache_entry_memory::CacheEntryMemory
                    => MssqlCacheEntryMemory(crate::plan_cache::memory::MssqlCacheEntryMemory);
                BlockingStatements = crate::activity::blocking::statements::ChainStatements => ;
                CompilerAdmission = crate::activity::reads::held::compiler_admission::CompilerAdmission
                    => CompilerWaiter(crate::request_work::compiler::CompilerWaiterObservation<Request>);
                CurrentRequestMemory = crate::activity::reads::held::memory::CurrentRequestMemory
                    => ExecutionGrant(crate::request_work::memory::ExecutionGrantObservation<Request>);
                PageWaitTargets = crate::activity::reads::held::page_targets::PageWaitTargets
                    => PageWait(crate::request_work::page_waits::PageWaitObservation<Request>);
                PageWaitWriters = crate::activity::reads::held::page_targets::writers::PageWaitWriters
                    => PageWaitWriters(crate::request_work::page_waits::writers::PageWaitWriterObservation<Request>);
                PageTaskHolders = crate::activity::reads::held::page_targets::holders::PageTaskHolders
                    => PageTaskHolders(crate::request_work::page_waits::holders::PageTaskHolderObservation<Request>);
                WaitCounters = crate::resources::reads::counters::WaitCounters => ;
                ProcessCpu = crate::resources::reads::processors::ProcessCpu => ;
                NumaNodes = crate::resources::reads::numa_nodes::NumaNodes => ;
                DatabasePerformanceCounters
                    = crate::resources::reads::performance::database::DatabasePerformanceCounters => ;
                SuspectPages = crate::suspect_pages::SuspectPages
                    => SuspectPages(crate::suspect_pages::SuspectPageSample);
                Cdc = crate::operations::reads::cdc::ChangeDataCapture
                    => MssqlCdc(crate::operations::cdc::MssqlCdcObservation);
                ChangeFeed = crate::operations::reads::change_feed::ChangeFeed
                    => MssqlChangeFeed(crate::operations::change_feed::MssqlChangeFeedObservation);
                HyperscaleLogComponents = crate::resources::hyperscale_log_components::HyperscaleLogComponents
                    => HyperscaleLogComponent(crate::resources::hyperscale_log_components::HyperscaleLogComponent);
                PlanCacheSummary = crate::plan_cache::reads::summary::CacheTotals => ;
                QueryCompilation = crate::query_store::reads::compilation::QueryCompilation
                    => MssqlQueryCompilation(crate::query_store::compilation::MssqlQueryCompilation);
                Tuning = crate::query_store::reads::tuning::Tuning
                    => MssqlTuningAutomaticOption(crate::workload_advice::AutomaticTuningOption),
                    MssqlTuningRecommendation(crate::workload_advice::originals::NativeTuningRecommendation),
                    MssqlTuningForcedPlan(crate::workload_advice::originals::NativeForcedPlan),
                    MssqlTuningQueryHint(crate::workload_advice::originals::NativeQueryHint);
            }
            shared {
                crate::activity::reads::held::blocking::BlockingChain => ;
                crate::activity::reads::held::census::DatabaseActivity => ;
                crate::activity::reads::held::census::InstanceActivity => ;
                crate::activity::reads::held::current_request_work::CurrentRequestWork
                    => CurrentRequestWork(crate::request_work::original::MssqlCurrentRequestWorkObservation);
                crate::activity::reads::held::readable_secondary_recovery::ReadableSecondaryRecovery
                    => ReadableSecondaryRecovery(culprit_protocol::secondary_recovery::SecondaryRecoveryPoint<
                        culprit_protocol::activity::ActivityRequestFocus<Request>,
                        crate::replication::recovery::MssqlRecoveryEndpoint
                    >);
                crate::activity::reads::held::compiler_admission::SharedCompilerAdmission => ;
                crate::activity::reads::held::memory::FocusedRequestMemory => ;
                crate::activity::reads::held::page_targets::PageWaitTasks => ;
                crate::activity::reads::held::page_targets::SharedTempdbPageWaitTargets => ;
                crate::activity::reads::held::page_targets::FocusedPageWait => ;
                crate::activity::reads::held::page_targets::FocusedSharedTempdbPageWait => ;
                crate::resources::reads::counters::InstanceWaitCounters => ;
                crate::resources::reads::counters::PoolWaitCounters => ;
                crate::resources::reads::history::ResourceHistory => ;
                crate::resources::reads::history::PoolResourceHistory => ;
                crate::resources::reads::history::managed_instance::ManagedInstanceResourceHistory => ;
                crate::deadlock_history::reads::database::DatabaseDeadlocks => ;
                crate::deadlock_history::reads::system_health::SystemHealthDeadlocks => ;
                crate::query_store::reads::history::QueryHistory => ;
                crate::catalog::reads::settings::Settings => ;
                crate::operations::reads::cleanup::Cleanup => ;
                crate::operations::reads::current::reads::DatabaseOperational => ;
                crate::operations::reads::current::reads::InstanceOperational => ;
                crate::operations::reads::current::reads::PoolOperational => ;
                crate::agent_jobs::reads::AgentJobs
                    => MssqlAgentJob(crate::agent_jobs::MssqlAgentJob), MssqlAgentStep(crate::agent_jobs::MssqlAgentStep),
                    MssqlAgentHistory(crate::agent_jobs::MssqlAgentHistory),
                    MssqlAgentContext(crate::agent_jobs::MssqlAgentContext);
                crate::replication::reads::Replication => ;
                crate::resources::reads::history::pool::settings::PoolSettings => ;
                crate::native_failures::reads::NativeFailures
                    => MssqlExtendedEvent(culprit_mssql_portable::plan::MssqlExtendedEventObservation);
                crate::native_failures::reads::DatabaseNativeFailures => ;
                crate::plan_cache::reads::capture::statement_plans::StatementPlans
                    => MssqlStatementPlan(crate::plan_cache::definitions::MssqlStatementPlan);
                crate::plan_cache::reads::capture::retained_definitions::RetainedPlans
                    => MssqlRetainedPlan(crate::plan_cache::definitions::MssqlRetainedPlanDefinition);
            }
        }
    };
}
pub(crate) use every_read;

/// Opens or checks a read without knowing which one it is.
pub trait ReadVisitor {
    type Output;
    fn point<R: PointRead>(self) -> Self::Output;
    fn paged<R: PagedRead>(self) -> Self::Output;
    fn selected<R: SelectedRead>(self) -> Self::Output;
}

macro_rules! declare_reads {
    (
        forms { $($dataset:ident = $form:ident $read:ty => $fact:ident($row:ty);)* }
        every_engine { $($common:ident = $common_form:ident $common_read:ty => $common_fact:ident($common_row:ty);)* }
        selected { $($about:ident = $about_read:ty => $about_fact:ident($about_row:ty), $selection:ident($target:ty), $scope:ident { $seen:ident: $seen_ty:ty };)* }
        own { $($own:ident = $own_read:ty => $($own_fact:ident($own_row:ty)),*;)* }
        shared { $($shared_read:ty => $($shared_fact:ident($shared_row:ty)),*;)* }
    ) => {
        /// A read that has one of the forms.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum DeclaredRead {
            $($dataset,)*
            $($common,)*
            $($about,)*
        }

        impl DeclaredRead {
            /// In the order of the table.
            pub const ALL: &[Self] = &[$(Self::$dataset,)* $(Self::$common,)* $(Self::$about,)*];

            pub fn visit<V: ReadVisitor>(self, visitor: V) -> V::Output {
                match self {
                    $(Self::$dataset => visitor.$form::<$read>(),)*
                    $(Self::$common => visitor.$common_form::<$common_read>(),)*
                    $(Self::$about => visitor.selected::<$about_read>(),)*
                }
            }
        }

        $(
            impl Listed for $read {
                const NAME: DeclaredRead = DeclaredRead::$dataset;
                const DATASET: DatasetFields<MssqlDataset> = DatasetFields::Native(MssqlDataset::$dataset);
                fn into_fact<Request, Source, Row>(row: Self::Row) -> MssqlFact<Request, Source, Row> {
                    MssqlFact::$fact(Box::new(row))
                }
            }
        )*

        $(
            impl Listed for $common_read {
                const NAME: DeclaredRead = DeclaredRead::$common;
                const DATASET: DatasetFields<MssqlDataset> = DatasetFields::$common;
                fn into_fact<Request, Source, Row>(row: Self::Row) -> MssqlFact<Request, Source, Row> {
                    MssqlFact::$common_fact(Box::new(row))
                }
            }
        )*

        $(
            impl Listed for $about_read {
                const NAME: DeclaredRead = DeclaredRead::$about;
                const DATASET: DatasetFields<MssqlDataset> = DatasetFields::Native(MssqlDataset::$about);
                fn into_fact<Request, Source, Row>(row: Self::Row) -> MssqlFact<Request, Source, Row> {
                    MssqlFact::$about_fact(Box::new(row))
                }
            }

            impl ListedAbout for $about_read {
                type Target = $target;
                type Seen = $seen_ty;
                const KIND: MssqlFocusedRecipeKind = MssqlFocusedRecipeKind::$about;
                const SEEN: &'static str = stringify!($seen);
                fn into_selection<Request, Source, Row>(target: Box<$target>) -> MssqlFact<Request, Source, Row> {
                    MssqlFact::$selection(target)
                }
                fn target_of<Request, Source, Row>(selection: &MssqlFact<Request, Source, Row>) -> Option<&$target> {
                    if let MssqlFact::$selection(target) = selection { Some(target) } else { None }
                }
                fn into_scope<Request, Source, Row>(
                    target: Box<$target>,
                    $seen: $seen_ty,
                    database_writable: bool,
                ) -> MssqlFact<Request, Source, Row> {
                    MssqlFact::$scope { target, $seen, database_writable }
                }
                fn scope_of<Request, Source, Row>(fact: &MssqlFact<Request, Source, Row>) -> Option<Scope<'_, Self>> {
                    let MssqlFact::$scope { target, $seen, database_writable } = fact else { return None };
                    Some(Scope { target, seen: $seen, database_writable: *database_writable })
                }
            }
        )*

        const _: () = {
            $(<$read as DeclaredRecipe>::RECIPE.is_sound(Selects::Dataset(<$read as Listed>::DATASET));)*
            $(assert!($form::is_sound::<$read>(), "its form can't read what the recipe asks for");)*
            $(<$common_read as DeclaredRecipe>::RECIPE.is_sound(Selects::Dataset(<$common_read as Listed>::DATASET));)*
            $(assert!($common_form::is_sound::<$common_read>(), "its form can't read what the recipe asks for");)*
            $(<$about_read as DeclaredRecipe>::RECIPE.is_sound(Selects::Focused(<$about_read as ListedAbout>::KIND));)*
            $(assert!(selected::is_sound::<$about_read>(), "its form can't read what the recipe asks for");)*
            $(<$own_read as DeclaredRecipe>::RECIPE.is_sound(<$own_read as OwnRead>::SELECTS);)*
            $(<$shared_read as DeclaredRecipe>::RECIPE.is_sound(<$shared_read as OwnRead>::SELECTS);)*
        };

        /// The recipes of the table, in its order.
        pub(crate) const RECIPES: &[CaptureRead] = &[
            $(CaptureRead::declared::<$read>(),)*
            $(CaptureRead::declared::<$common_read>(),)*
            $(CaptureRead::selected::<$about_read>(),)*
            $(CaptureRead::own::<$own_read>(),)*
            $(CaptureRead::own::<$shared_read>(),)*
        ];

        /// What only the tests ask the reads of the table.
        #[cfg(any(test, feature = "native-test-support"))]
        pub const TRIED: &[Tried] = &[
            $(Tried::read::<$read>(),)*
            $(Tried::read::<$common_read>(),)*
            $(Tried::read::<$about_read>(),)*
            $(Tried::read::<$own_read>(),)*
            $(Tried::read::<$shared_read>(),)*
        ];

        impl<Session: RequestSession, Lock: ActivityLock, Source, Row> MssqlFact<RequestPoint<Session, Lock>, Source, Row> {
            /// The row, if a read has such ones. A scan has others.
            pub(crate) fn read_row(&self) -> Option<&dyn declaration::AnyRow> {
                match self {
                    $(Self::$fact(row) => Some(&**row),)*
                    $(Self::$common_fact(row) => Some(&**row),)*
                    $(Self::$about_fact(row) => Some(&**row),)*
                    $($(Self::$own_fact(row) => Some(&**row),)*)*
                    $($(Self::$shared_fact(row) => Some(&**row),)*)*
                    _ => None,
                }
            }

            pub(crate) fn read_row_mut(&mut self) -> Option<&mut dyn declaration::AnyRow> {
                match self {
                    $(Self::$fact(row) => Some(&mut **row),)*
                    $(Self::$common_fact(row) => Some(&mut **row),)*
                    $(Self::$about_fact(row) => Some(&mut **row),)*
                    $($(Self::$own_fact(row) => Some(&mut **row),)*)*
                    $($(Self::$shared_fact(row) => Some(&mut **row),)*)*
                    _ => None,
                }
            }

            /// Whether a read of the table alone has such rows, so that they say themselves how they are told apart.
            #[cfg(any(test, feature = "native-test-support"))]
            pub fn is_of_a_read(&self) -> bool {
                self.read_row().is_some()
            }

            /// Where the row says that it has a customer's text, also if this one has none there.
            #[cfg(any(test, feature = "native-test-support"))]
            pub fn masked_places(&self) -> Vec<&'static str> {
                self.read_row().map(|row| row.places()).unwrap_or_default()
            }

            /// Those of them that repeat the request of the question, which no poll reads a text for.
            #[cfg(any(test, feature = "native-test-support"))]
            pub fn asked_places(&self) -> &'static [&'static str] {
                self.read_row().map(|row| row.asked_places()).unwrap_or_default()
            }
        }

        impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
            /// What the read calls the rows that it takes. `None` for those of a scan.
            pub(crate) fn read_sources(&self) -> Option<&'static [&'static str]> {
                match self {
                    $(Self::$fact(_) => Some(DeclaredRead::$dataset.recipe().sources),)*
                    $(Self::$common_fact(_) => Some(DeclaredRead::$common.recipe().sources),)*
                    $(Self::$about_fact(_) => Some(DeclaredRead::$about.recipe().sources),)*
                    $($(Self::$own_fact(_) => Some(<$own_read as OwnRead>::SOURCES),)*)*
                    $($(Self::$shared_fact(_) => Some(<$shared_read as OwnRead>::SOURCES),)*)*
                    _ => None,
                }
            }

            /// What the archive takes the row as. `None` if its read fills no dataset.
            pub(crate) fn read_stream(&self) -> Option<TelemetryStream> {
                match self {
                    $($(Self::$own_fact(_) => Some(<$own_read as FillsDataset>::CAPTURES.streams[0]),)*)*
                    $($(Self::$shared_fact(_) => stream_of(<$shared_read as OwnRead>::SELECTS),)*)*
                    _ => self.declared_read().map(DeclaredRead::stream),
                }
            }

            /// The read that took the row, if it has a form.
            pub fn declared_read(&self) -> Option<DeclaredRead> {
                match self {
                    $(Self::$fact(_) => Some(DeclaredRead::$dataset),)*
                    $(Self::$common_fact(_) => Some(DeclaredRead::$common),)*
                    $(Self::$about_fact(_) => Some(DeclaredRead::$about),)*
                    _ => None,
                }
            }

            /// What the capture of a selected read recorded about its object.
            pub(crate) fn read_scope<'a>(&'a self) -> Option<Box<dyn AnyScope<'a> + 'a>> {
                $(if let Some(scope) = <$about_read as ListedAbout>::scope_of(self) {
                    return Some(Box::new(scope));
                })*
                None
            }

            /// What a request for a selected read asks, and whether a server can have such an object.
            pub(crate) fn read_selection(&self) -> Option<(MssqlFocusedRecipeKind, bool)> {
                match self {
                    $(Self::$selection(target) => Some((MssqlFocusedRecipeKind::$about, target.can_be_asked())),)*
                    _ => None,
                }
            }

            /// Whether the capture is about the object that the request names.
            pub(crate) fn answers_selection(&self, selection: &Self) -> bool {
                match (self, selection) {
                    $((Self::$scope { target, .. }, Self::$selection(asked)) => target == asked,)*
                    _ => false,
                }
            }
        }

        /// The dataset of a selected read, by what its request is called.
        pub const fn dataset_about(kind: MssqlFocusedRecipeKind) -> MssqlDataset {
            match kind {
                $(MssqlFocusedRecipeKind::$about => MssqlDataset::$about,)*
                _ => panic!("no selected read has this name"),
            }
        }

        impl DeclaredRead {
            pub const fn dataset(self) -> DatasetFields<MssqlDataset> {
                match self {
                    $(Self::$dataset => <$read as Listed>::DATASET,)*
                    $(Self::$common => <$common_read as Listed>::DATASET,)*
                    $(Self::$about => <$about_read as Listed>::DATASET,)*
                }
            }

            /// Which process may answer for a database, so that the capture names both.
            pub(crate) fn answered_by(self) -> Option<LocalResourceRead> {
                match self {
                    $(Self::$dataset => $form::answered_by::<$read>(),)*
                    $(Self::$common => $common_form::answered_by::<$common_read>(),)*
                    $(Self::$about => selected::facts::<$about_read>().answered_by,)*
                }
            }

            /// What the checks do with its rows.
            pub(crate) fn read_by(self) -> ScanUse<DatabaseAnalysis> {
                match self {
                    $(Self::$dataset => <$read as DatasetRead>::READ_BY,)*
                    $(Self::$common => <$common_read as DatasetRead>::READ_BY,)*
                    $(Self::$about => <$about_read as DatasetRead>::READ_BY,)*
                }
            }

            const fn saved(self) -> Saved {
                match self {
                    $(Self::$dataset => <$read as DatasetRead>::SAVED,)*
                    $(Self::$common => <$common_read as DatasetRead>::SAVED,)*
                    $(Self::$about => <$about_read as DatasetRead>::SAVED,)*
                }
            }

            /// The read that fills the dataset.
            pub(crate) const fn of(dataset: DatasetFields<MssqlDataset>) -> Option<Self> {
                match dataset {
                    $(DatasetFields::Native(MssqlDataset::$dataset) => Some(Self::$dataset),)*
                    $(DatasetFields::$common => Some(Self::$common),)*
                    $(DatasetFields::Native(MssqlDataset::$about) => Some(Self::$about),)*
                    _ => None,
                }
            }
        }

        /// What the reads of the table say about a dataset that only SQL Server has.
        pub(crate) fn facts_of(dataset: MssqlDataset) -> DatasetFacts {
            match dataset {
                $(MssqlDataset::$dataset => $form::facts::<$read>(),)*
                $(MssqlDataset::$about => selected::facts::<$about_read>(),)*
                $(MssqlDataset::$own => <$own_read as FillsDataset>::CAPTURES.facts(),)*
            }
        }

        /// How often a collector reads the dataset by itself.
        pub(crate) fn repeats_every(dataset: MssqlDataset) -> Option<u32> {
            match dataset {
                $(MssqlDataset::$dataset => <$read as DeclaredRecipe>::RECIPE.repeats.seconds(),)*
                $(MssqlDataset::$own => <$own_read as DeclaredRecipe>::RECIPE.repeats.seconds(),)*
                _ => None,
            }
        }

        /// The datasets of the table that every engine has, for a `match` that also has others.
        macro_rules! common_datasets_of_reads {
            () => { $(DatasetFields::$common)|* };
        }
        pub(crate) use common_datasets_of_reads;

        /// The facts of the table, for a `match` that also has others.
        macro_rules! facts_of_reads {
            () => { $(Self::$fact(_))|* $(| Self::$common_fact(_))* $(| Self::$about_fact(_))* $($(| Self::$own_fact(_))*)* $($(| Self::$shared_fact(_))*)* };
        }
        pub(crate) use facts_of_reads;

        /// The same for the requests and the scopes of the selected reads, and for what their requests are called.
        macro_rules! selections_of_reads {
            () => { $(Self::$selection(_))|* };
        }
        pub(crate) use selections_of_reads;
        macro_rules! scopes_of_reads {
            () => { $(Self::$scope { .. })|* };
        }
        pub(crate) use scopes_of_reads;
        macro_rules! kinds_of_reads {
            () => { $(MssqlFocusedRecipeKind::$about)|* };
        }
        pub(crate) use kinds_of_reads;
    };
}
every_read! { declare_reads }

impl DeclaredRead {
    /// What the read declares, as every other recipe says it.
    pub const fn recipe(self) -> &'static CaptureRead {
        &RECIPES[self as usize]
    }

    /// What the archive takes its rows as.
    pub(crate) fn stream(self) -> TelemetryStream {
        first_stream(self.dataset())
    }

    /// What the coverage and the rows of the read are called.
    pub fn source(self) -> &'static str {
        self.saved().source
    }

    /// What a saved capture calls the read.
    pub fn capture(self) -> &'static str {
        self.saved().capture
    }
}

fn first_stream(dataset: DatasetFields<MssqlDataset>) -> TelemetryStream {
    dataset.common_streams().unwrap_or_else(|own| <MssqlFact<(), (), ()> as OwnDatasets>::streams(own))[0]
}

/// The same for what a request selects, if that is a dataset.
fn stream_of(selects: Selects) -> Option<TelemetryStream> {
    let dataset = match selects {
        Selects::Dataset(dataset) | Selects::Source(dataset, _) => dataset,
        Selects::Question(question) => crate::source_read::definition(question).dataset,
        _ => return None,
    };
    Some(first_stream(dataset))
}

/// The sources of the table that the archive has no place for, after those that no read of the table has.
pub(crate) const fn outside_archive<const N: usize>(
    others: &[&'static str],
    archive: ArchiveSources,
) -> [&'static str; N] {
    let mut sources = [""; N];
    let mut count = 0;
    while count < others.len() {
        sources[count] = others[count];
        count += 1;
    }
    let mut read = 0;
    while read < RECIPES.len() {
        let mut position = 0;
        while position < RECIPES[read].sources.len() {
            if is_outside(&archive, read, position) {
                sources[count] = RECIPES[read].sources[position];
                count += 1;
            }
            position += 1;
        }
        read += 1;
    }
    assert!(count == N, "count_outside_archive counts the same sources");
    sources
}

pub(crate) const fn count_outside_archive(archive: ArchiveSources) -> usize {
    let mut count = 0;
    let mut read = 0;
    while read < RECIPES.len() {
        let mut position = 0;
        while position < RECIPES[read].sources.len() {
            if is_outside(&archive, read, position) {
                count += 1;
            }
            position += 1;
        }
        read += 1;
    }
    count
}

/// Whether the archive has no place for this source of the read, and no read before it has the source too.
const fn is_outside(archive: &ArchiveSources, read: usize, position: usize) -> bool {
    let source = RECIPES[read].sources[position];
    let mut before = 0;
    while before < read {
        if contains_id(RECIPES[before].sources, source) {
            return false;
        }
        before += 1;
    }
    !archive.accounts_for(source)
}

#[cfg(test)]
mod tests;
