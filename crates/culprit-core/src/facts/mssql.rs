//! SQL Server native facts (`MssqlFact`).

mod investigations;
pub use investigations::PageWaitTargetCapture;
mod snapshot;
mod telemetry;
pub use snapshot::*;

use crate::operations::MemoryFailureSnapshot;
use crate::telemetry::*;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Closed catalog of SQL Server facts across live scans, captures, object definitions, replication, and scopes.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum MssqlFact {
    SourceQuestion(MssqlQuestion),
    FocusedRequestMemoryScope {
        result: Box<ActivityRequestMemoryFocusResult>,
    },
    ReadableSecondaryRecoveryScope,
    // Snapshot & read containers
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
    ChangeCapture(Box<RecordedChangeCaptureHistories>),
    NumaNodes(RecordedOperationalRead),
    ProcessCpuOriginal(RecordedOperationalRead),
    TempdbMetadataMemory(Box<CapturedOperationalRead>),
    HyperscaleLogComponents(Box<CapturedOperationalRead>),
    QueryCompilation(Box<CompilationSnapshot>),
    AgentJobs {
        snapshot: Box<MssqlAgentJobsSnapshot>,
        read_complete: bool,
    },
    ExtendedEvents(Box<MssqlExtendedEventsSnapshot>),
    MemoryFailures(Box<MemoryFailureSnapshot>),
    Cleanup(Box<CleanupSnapshot>),
    Storage(Box<StorageRead>),
    DatabasePropertiesRead(Box<DatabasePropertiesRead>),
    PageWaits(Box<PageWaitSnapshot>),
    TaskSpaceRead(Box<TaskSpaceSnapshot>),
    CompilerAdmission(Box<CompilerAdmissionSnapshot>),
    DatabasePerformanceCounters(Box<RecordedPerformanceCounters>),
    RuntimeFragments(Box<RecordedQueryHistoryRead>),
    QueryWaitFragments(Box<RecordedQueryHistoryRead>),

    // Operational sample rows
    MssqlDatabaseFile(Box<MssqlDatabaseFile>),
    DatabaseProperties(Box<DatabasePropertiesObservation>),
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
    MssqlCleanupTransaction(Box<MssqlCleanupTransaction>),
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
    SuspectPageHistory(Box<MssqlSuspectPageHistory>),
    CompilerWaiter(Box<CompilerWaiterObservation>),
    PageWait(Box<PageWaitObservation>),
    PageWaitWriters(Box<PageWaitWriterObservation>),
    PageTaskHolders(Box<PageTaskHolderObservation>),
    TaskSpace(Box<TaskSpaceObservation>),
    ConfiguredLogRateLimits(Box<ConfiguredLogRateLimits>),
    ExecutionGrant(Box<ExecutionGrantObservation>),
    Queue(QueueSample),
    FileIo(Box<FileIoCounters>),
    ReadableSecondaryRecovery(Box<MssqlReadableSecondaryRecoveryPoint>),
    CurrentRequestWork(Box<MssqlCurrentRequestWorkObservation>),

    // Object-definition, tuning, replication, and session-accounting facts
    MssqlTuningAutomaticOption(crate::AutomaticTuningOption),
    MssqlTuningRecommendation(Box<NativeTuningRecommendation>),
    MssqlTuningForcedPlan(Box<NativeForcedPlan>),
    MssqlTuningQueryHint(Box<NativeQueryHint>),
    MssqlForeignKey(Box<MssqlForeignKey>),
    MssqlColumn(Box<MssqlColumnDefinition>),
    MssqlCheckConstraint(Box<MssqlCheckConstraint>),
    MssqlObject(Box<MssqlCatalogObject>),
    MssqlDmlTrigger(Box<MssqlDmlTrigger>),
    MssqlPartitionBoundary(Box<MssqlPartitionBoundary>),
    MssqlCachedDefinition(Box<MssqlCachedDefinition>),
    MssqlRetainedPlan(Box<MssqlRetainedPlanDefinition>),
    AvailabilityGroup(Box<AvailabilityReplicaSample>),
    GeoLink(Box<GeoReplicationSample>),
    HyperscaleReplica(Box<MssqlHyperscaleReplica>),
    AzureReplicaState(Box<MssqlAzureReplicaState>),
    MssqlSessionReadWork(Box<MssqlSessionReadWork>),

    // Source-observation header scopes
    MssqlReadableResources(Box<MssqlReadableResourceHistory>),
    MssqlManagedInstanceResourcesScope(Box<MssqlManagedInstanceResourceHistory>),
    SuspectPagesScope {
        native_database: Box<NativeIdentity>,
        database_writable: bool,
    },
    BackupHistoryScope {
        scope: Box<MssqlBackupHistoryScope>,
        database_writable: bool,
    },
    MssqlAgentJobsScope {
        metadata: Box<MssqlAgentJobsMetadata>,
    },
    CacheEntryMemoryScope {
        focus: Box<CacheEntryMemoryFocus>,
    },
    MssqlPoolCurrentScope {
        authority: Box<MssqlPoolCurrentAuthority>,
    },
    MssqlPoolSettingsScope {
        membership: Box<MssqlPoolSettingsMembership>,
    },
    MssqlReplicationScope {
        scope: Box<MssqlReplicationScope>,
        database_writable: bool,
    },
    TableMemoryScope {
        target: Box<MssqlObjectIdentity>,
        metadata: Box<MssqlTableMemoryMetadata>,
        database_writable: bool,
    },
    ColumnstoreRowgroupsScope {
        target: Box<MssqlColumnstoreTarget>,
        index_type: u8,
        database_writable: bool,
    },
    FullTextPopulationsScope {
        target: Box<MssqlFullTextPopulationTarget>,
        metadata: Box<MssqlFullTextPopulationMetadata>,
        database_writable: bool,
    },
    DatabasePerformanceCountersScope {
        native_database: Box<NativeIdentity>,
        database_writable: bool,
    },
    PageWaitTargetsScope {
        database_writable: Option<bool>,
        original_activity: Option<DiagnosticCaptureRef>,
    },
    FocusedPageWaitScope {
        result: Box<ActivityWaitFocusResult>,
    },
    PageTaskHoldersScope {
        focus: Box<PageTaskHolderFocus>,
        database_writable: Option<bool>,
    },
    PageWaitWritersScope {
        focus: Box<PageWaitWriterFocus>,
        database_writable: Option<bool>,
    },
    FocusedCompilationAdmissionScope {
        result: Box<ActivityCompilationAdmissionFocusResult>,
    },

    // Snapshot selection targets
    TableMemorySelection(Box<MssqlObjectIdentity>),
    ColumnstoreRowgroupsSelection(Box<MssqlColumnstoreTarget>),
    FullTextPopulationsSelection(Box<MssqlFullTextPopulationTarget>),
    CacheEntryMemorySelection(Box<CacheEntryMemoryFocus>),
    PageWaitTasksSelection {
        activity: DiagnosticCaptureRef,
        original_context: Box<NativeReadContext>,
        original_requests: Vec<ActivityRequestSelector>,
    },
    PageWaitWritersSelection(Box<PageWaitWriterFocus>),
    PageTaskHoldersSelection(Box<PageTaskHolderFocus>),
}

impl MssqlFact {
    pub(super) fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        match self {
            Self::SourceQuestion(question) => Some(SourceReadQuestion::Mssql(*question)),
            Self::ReadableSecondaryRecoveryScope => Some(SourceReadQuestion::ReadableSecondaryRecovery),
            _ => None,
        }
    }

    pub(crate) fn recovery_reader(
        &self,
        source: &CollectionDescription,
    ) -> Option<(FocusedRequestMembership, &ActivityObservation)> {
        match self {
            Self::ReadableSecondaryRecovery(point) if point.fits_source(source) => {
                Some((point.membership, &point.focus.original))
            }
            _ => None,
        }
    }

    pub(crate) fn is_jobs_scope(&self) -> bool {
        matches!(self, Self::MssqlAgentJobsScope { .. })
    }

    pub(crate) fn as_cluster_health(&self) -> Option<&crate::operations::ClusterHealth> {
        None
    }

    pub(crate) fn as_multixact(&self) -> Option<&crate::operations::FreezeAge> {
        None
    }

    pub(crate) fn as_file_health(&self) -> Option<&crate::operations::SqliteFileHealth> {
        None
    }

    pub(crate) fn is_valid_sample(&self) -> bool {
        match self {
            Self::MssqlDatabaseFile(file) => file.is_valid(),
            Self::DatabaseProperties(point) => point.is_valid(),
            Self::MssqlInstanceResources(point) => point.is_valid(),
            Self::SuspectPageHistory(point) => point.is_valid(),
            Self::MssqlWorkerStarvation(point) => point.is_valid(),
            Self::MssqlCurrentExecutionProfile(point) => point.is_valid(),
            Self::MssqlOutOfMemory(obs) => obs.is_valid(),
            Self::MssqlExtendedEvent(obs) => obs.is_valid(),
            Self::MssqlAgentJob(point) => point.is_valid(),
            Self::MssqlAgentStep(point) => point.is_valid(),
            Self::MssqlAgentHistory(point) => point.is_valid(),
            Self::MssqlAgentContext(point) => point.is_valid(),
            Self::MssqlCdc(point) => point.is_valid(),
            Self::MssqlChangeFeed(point) => point.is_valid(),
            Self::MssqlBackupHistory(point) => point.is_valid(),
            Self::MssqlColumnstoreRowgroup(point) => point.is_valid(),
            Self::MssqlTableMemory(point) => point.is_valid(),
            Self::MssqlFullTextPopulation(point) => point.is_valid(),
            Self::MssqlCleanupHorizon(horizon) => horizon.is_valid(),
            Self::MssqlPersistentVersionStore(store) => store.is_valid(),
            Self::MssqlStatementGrants(grants) => grants.is_valid(),
            Self::MssqlCacheEntryMemory(entry) => entry.is_valid(),
            Self::MssqlIndexOperations(index) => index.is_valid(),
            Self::MssqlTable(table) => table.is_valid(),
            Self::MssqlStatistics(statistics) => statistics.is_valid(),
            Self::MssqlIndex(index) => index.is_valid(),
            Self::MssqlMissingIndex(index) => index.is_valid(),
            Self::MssqlQueryCompilation(compilation) => compilation.is_valid(),
            Self::HyperscaleLogComponent(point) => point.is_valid(),
            Self::MssqlCachedRuntime(runtime) => runtime.is_valid(),
            Self::CompilerWaiter(waiter) => waiter.is_valid(),
            Self::PageWait(obs) => obs.is_valid(),
            Self::PageWaitWriters(obs) => obs.is_valid(),
            Self::PageTaskHolders(obs) => obs.is_valid(),
            Self::TaskSpace(obs) => obs.is_valid(),
            Self::ConfiguredLogRateLimits(point) => point.is_valid(),
            Self::ExecutionGrant(grant) => grant.is_valid(),
            Self::Queue(queue) => queue.is_valid(),
            Self::FileIo(counters) => counters.is_valid(),
            Self::ReadableSecondaryRecovery(point) => point.is_valid(),
            Self::CurrentRequestWork(point) => point.is_valid(),
            _ => false,
        }
    }

    pub(crate) fn matches_sample_key(&self, key: &str) -> bool {
        let expected = match self {
            Self::MssqlCdc(point) => point.key(),
            Self::MssqlChangeFeed(point) => point.key(),
            Self::MssqlBackupHistory(point) => point.key(),
            Self::MssqlColumnstoreRowgroup(point) => point.key(),
            Self::MssqlTableMemory(point) => point.key(),
            Self::MssqlFullTextPopulation(point) => point.key(),
            Self::MssqlWorkerStarvation(point) => point.key(),
            Self::MssqlCurrentExecutionProfile(point) => point.key(),
            Self::MssqlOutOfMemory(obs) => obs.key(),
            Self::MssqlExtendedEvent(obs) => obs.key(),
            Self::MssqlAgentJob(point) => point.key(),
            Self::MssqlAgentStep(point) => point.key(),
            Self::MssqlAgentHistory(point) => point.key(),
            Self::MssqlAgentContext(point) => point.key(),
            Self::MssqlStatementGrants(grants) => grants.context.identity.key(),
            Self::MssqlCacheEntryMemory(entry) => entry.key(),
            Self::MssqlIndexOperations(index) => index.identity.key(),
            Self::MssqlTable(table) => table.identity.key(),
            Self::MssqlStatistics(statistics) => statistics.key(),
            Self::MssqlIndex(index) => index.key(),
            Self::MssqlMissingIndex(index) => index.key(),
            Self::MssqlQueryCompilation(compilation) => compilation.key(),
            Self::MssqlDatabaseFile(file) => file.key(),
            Self::DatabaseProperties(point) => point.key(),
            Self::MssqlInstanceResources(point) => point.key(),
            Self::HyperscaleLogComponent(point) => point.key(),
            Self::SuspectPageHistory(point) => point.key(),
            Self::MssqlCachedRuntime(runtime) => runtime.context.identity.key(),
            Self::CompilerWaiter(waiter) => waiter.key(),
            Self::PageWait(obs) => obs.key(),
            Self::PageWaitWriters(obs) => obs.key(),
            Self::PageTaskHolders(obs) => obs.key(),
            Self::TaskSpace(obs) => obs.key(),
            Self::ConfiguredLogRateLimits(point) => point.key(),
            Self::ExecutionGrant(grant) => grant.key(),
            Self::ReadableSecondaryRecovery(point) => point.key(),
            Self::CurrentRequestWork(point) => point.key(),
            Self::MssqlCleanupHorizon(_) | Self::MssqlPersistentVersionStore(_) | Self::Queue(_) | Self::FileIo(_) => {
                return true;
            }
            _ => return false,
        };
        expected.is_ok_and(|expected| expected == key)
    }

    pub(crate) fn matches_sample_source(&self, source: &str) -> bool {
        match self {
            Self::MssqlCdc(point) => source == point.source(),
            Self::MssqlChangeFeed(point) => source == point.source(),
            Self::MssqlBackupHistory(_) => source == MSSQL_BACKUP_HISTORY_SOURCE,
            Self::MssqlColumnstoreRowgroup(_) => source == MSSQL_COLUMNSTORE_ROWGROUPS_SOURCE,
            Self::MssqlTableMemory(_) => source == MSSQL_TABLE_MEMORY_SOURCE,
            Self::MssqlFullTextPopulation(_) => source == MSSQL_FULL_TEXT_POPULATIONS_SOURCE,
            Self::MssqlAgentJob(_) => source == MSSQL_AGENT_JOBS_SOURCE,
            Self::MssqlAgentStep(_) => source == MSSQL_AGENT_STEPS_SOURCE,
            Self::MssqlAgentHistory(_) => source == MSSQL_AGENT_HISTORY_SOURCE,
            Self::MssqlAgentContext(_) => source == MSSQL_AGENT_CONTEXT_SOURCE,
            Self::CompilerWaiter(_) => source == crate::source_id::COMPILATION_GATEWAYS,
            Self::MssqlWorkerStarvation(_) => source == crate::source_id::WORKER_QUEUE,
            Self::MssqlCurrentExecutionProfile(_) => source == crate::source_id::CURRENT_EXECUTION_PROFILE,
            Self::HyperscaleLogComponent(_) => source == HYPERSCALE_LOG_COMPONENTS_SOURCE,
            Self::DatabaseProperties(_) => source == DATABASE_PROPERTIES_SOURCE,
            Self::SuspectPageHistory(_) => source == crate::source_id::SUSPECT_PAGES,
            Self::MssqlDatabaseFile(_) => source == crate::source_id::FILE_CAPACITY,
            Self::MssqlInstanceResources(_) => source == INSTANCE_RESOURCES_SOURCE,
            Self::PageWait(obs) => obs.source == source,
            Self::PageTaskHolders(point) => point.page.as_ref().is_none_or(|page| page.source == source),
            Self::PageWaitWriters(point) => point.page.as_ref().is_none_or(|page| page.source == source),
            Self::TaskSpace(obs) => obs.source == source,
            Self::ConfiguredLogRateLimits(_) => source == CONFIGURED_LOG_RATES_SOURCE,
            Self::ExecutionGrant(grant) => grant.source == source,
            Self::ReadableSecondaryRecovery(_) => source == crate::source_id::READABLE_SECONDARY_RECOVERY,
            _ => self.is_valid_sample(),
        }
    }

    pub(crate) fn redact_sample(&mut self, profile: &crate::Profile) {
        match self {
            Self::CompilerWaiter(waiter) => waiter.request.redact_for_grammar(profile.grammar()),
            Self::PageWait(obs) => obs.redact_for_grammar(profile.grammar()),
            Self::PageWaitWriters(obs) => obs.redact_with_profile(profile),
            Self::PageTaskHolders(obs) => obs.redact_for_grammar(profile.grammar()),
            Self::TaskSpace(obs) => obs.redact_for_grammar(profile.grammar()),
            Self::ExecutionGrant(grant) => grant.redact_for_grammar(profile.grammar()),
            Self::ReadableSecondaryRecovery(point) => point.redact_for_grammar(profile.grammar()),
            Self::CurrentRequestWork(obs) => obs.redact(),
            Self::MssqlWorkerStarvation(point) => {
                for request in &mut point.requests {
                    request.observation.redact_for_grammar(profile.grammar());
                }
            }
            Self::MssqlIndex(index) => index.redact(profile.grammar()),
            Self::MssqlExtendedEvent(obs) => obs.redact(),
            Self::MssqlCacheEntryMemory(entry) => entry.redact(profile.grammar()),
            Self::MssqlCurrentExecutionProfile(point) => point.redact(),
            Self::MssqlStatementGrants(grants) => {
                if let DefinitionPayload::Available { text, .. } = &grants.statement {
                    grants.statement = DefinitionPayload::sql_with_grammar(text, profile.grammar());
                }
            }
            Self::MssqlQueryCompilation(compilation) => {
                if let DefinitionPayload::Available { text, .. } = &compilation.statement {
                    compilation.statement = DefinitionPayload::sql_with_grammar(text, profile.grammar());
                }
            }
            _ => {}
        }
    }

    pub(crate) fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
        let reference = |kind, suffix: String, payload| DefinitionReference {
            kind,
            pointer: format!("{prefix}/{suffix}").into(),
            payload,
        };
        match self {
            Self::MssqlCacheEntryMemory(value) => value
                .statements
                .iter()
                .enumerate()
                .map(|(index, statement)| {
                    reference(DefinitionContentKind::Sql, format!("statements/{index}/statement"), &statement.statement)
                })
                .collect(),
            Self::MssqlIndex(value) => value
                .filter
                .as_ref()
                .map(|v| reference(DefinitionContentKind::Expression, "filter/payload".into(), &v.payload))
                .into_iter()
                .collect(),
            Self::TaskSpace(value) => value
                .request
                .as_ref()
                .map(|r| reference(DefinitionContentKind::Sql, "request/statement".into(), &r.statement))
                .into_iter()
                .collect(),
            Self::PageWait(value) => {
                vec![reference(DefinitionContentKind::Sql, "request/statement".into(), &value.request.statement)]
            }
            Self::PageTaskHolders(value) => {
                let mut fields = Vec::new();
                if let Some(page) = &value.page {
                    fields.push(reference(
                        DefinitionContentKind::Sql,
                        "page/request/statement".into(),
                        &page.request.statement,
                    ));
                }
                for (bound, point) in [("before", &value.before), ("after", &value.after)] {
                    if let Some(request) = &point.holder.request {
                        fields.push(reference(
                            DefinitionContentKind::Sql,
                            format!("{bound}/holder/request/statement"),
                            &request.statement,
                        ));
                    }
                }
                fields
            }
            Self::PageWaitWriters(value) => {
                let mut fields = Vec::new();
                if let Some(page) = &value.page {
                    fields.push(reference(
                        DefinitionContentKind::Sql,
                        "page/request/statement".into(),
                        &page.request.statement,
                    ));
                }
                for (index, candidate) in value.candidates.iter().enumerate() {
                    fields.push(reference(
                        DefinitionContentKind::Plan,
                        format!("candidates/{index}/plan"),
                        &candidate.plan,
                    ));
                    if let Some(request) = &candidate.request {
                        fields.push(reference(
                            DefinitionContentKind::Sql,
                            format!("candidates/{index}/request/statement"),
                            &request.statement,
                        ));
                    }
                }
                fields
            }
            Self::MssqlCurrentExecutionProfile(value) => {
                let mut fields = vec![reference(DefinitionContentKind::Sql, "statement".into(), &value.statement)];
                if let Some(work) = &value.work
                    && let MssqlCurrentRequestPlan::Observed { plan, .. } = &work.current_plan
                {
                    fields.push(reference(DefinitionContentKind::Plan, "work/current_plan/plan".into(), plan));
                }
                if let MssqlExecutionProfiles::Observed {
                    operators: MssqlExecutionOperators::Observed { nodes, .. },
                    ..
                } = &value.profiles
                {
                    for (index, node) in nodes.iter().enumerate() {
                        fields.push(reference(
                            DefinitionContentKind::Expression,
                            format!("profiles/operators/nodes/{index}/predicate"),
                            &node.predicate,
                        ));
                        fields.push(reference(
                            DefinitionContentKind::Expression,
                            format!("profiles/operators/nodes/{index}/seek_predicate"),
                            &node.seek_predicate,
                        ));
                    }
                }
                fields
            }
            Self::MssqlWorkerStarvation(value) => value
                .requests
                .iter()
                .enumerate()
                .map(|(index, request)| {
                    reference(
                        DefinitionContentKind::Sql,
                        format!("requests/{index}/observation/statement"),
                        &request.observation.statement,
                    )
                })
                .collect(),
            Self::CompilerWaiter(value) => {
                vec![reference(DefinitionContentKind::Sql, "request/statement".into(), &value.request.statement)]
            }
            Self::MssqlExtendedEvent(value) => {
                vec![reference(DefinitionContentKind::Sql, "statement".into(), &value.statement)]
            }
            Self::MssqlStatementGrants(value) => {
                vec![reference(DefinitionContentKind::Sql, "statement".into(), &value.statement)]
            }
            Self::MssqlQueryCompilation(value) => {
                vec![reference(DefinitionContentKind::Sql, "statement".into(), &value.statement)]
            }
            Self::MssqlColumn(column) => [
                column
                    .default
                    .as_ref()
                    .map(|v| reference(DefinitionContentKind::Expression, "default/payload".into(), &v.payload)),
                column
                    .computed
                    .as_ref()
                    .map(|v| reference(DefinitionContentKind::Expression, "computed/payload".into(), &v.payload)),
            ]
            .into_iter()
            .flatten()
            .collect(),
            Self::MssqlCheckConstraint(value) => {
                vec![reference(
                    DefinitionContentKind::Expression,
                    "definition/payload".into(),
                    &value.definition.payload,
                )]
            }
            Self::MssqlPartitionBoundary(value) => value
                .display_value
                .as_ref()
                .map(|v| reference(DefinitionContentKind::Expression, "display_value/payload".into(), &v.payload))
                .into_iter()
                .collect(),
            Self::MssqlCachedDefinition(value) => vec![
                reference(DefinitionContentKind::Sql, "statement/payload".into(), &value.statement.payload),
                reference(DefinitionContentKind::Plan, "estimated_plan/payload".into(), &value.estimated_plan.payload),
            ],
            Self::MssqlRetainedPlan(value) => vec![
                reference(DefinitionContentKind::Sql, "statement/payload".into(), &value.statement.payload),
                reference(DefinitionContentKind::Plan, "batch_plan/payload".into(), &value.batch_plan.payload),
            ],
            Self::ExecutionGrant(value) => value
                .request
                .as_ref()
                .map(|r| reference(DefinitionContentKind::Sql, "request/statement".into(), &r.statement))
                .into_iter()
                .collect(),
            Self::ReadableSecondaryRecovery(value) => vec![reference(
                DefinitionContentKind::Sql,
                "focus/original/statement".into(),
                &value.focus.original.statement,
            )],
            Self::CurrentRequestWork(value) => {
                let mut fields = vec![reference(DefinitionContentKind::Sql, "statement".into(), &value.statement)];
                if let MssqlCurrentRequestPlan::Observed { plan, .. } = &value.work.current_plan {
                    fields.push(reference(DefinitionContentKind::Plan, "work/current_plan/plan".into(), plan));
                }
                fields
            }
            Self::MssqlTuningRecommendation(value) => {
                vec![reference(DefinitionContentKind::Script, "script".into(), &value.script)]
            }
            Self::MssqlTuningQueryHint(value) => {
                vec![reference(DefinitionContentKind::Hint, "hint".into(), &value.hint)]
            }
            _ => Vec::new(),
        }
    }

    pub(crate) fn default_sample_scope(&self) -> crate::MeasurementScope {
        use crate::MeasurementScope;
        match self {
            Self::MssqlInstanceResources(_)
            | Self::MssqlWorkerStarvation(_)
            | Self::MssqlOutOfMemory(_)
            | Self::MssqlExtendedEvent(_)
            | Self::MssqlAgentJob(_)
            | Self::MssqlAgentStep(_)
            | Self::MssqlAgentHistory(_)
            | Self::MssqlAgentContext(_)
            | Self::CompilerWaiter(_)
            | Self::TaskSpace(_) => MeasurementScope::Server,
            _ => MeasurementScope::Database,
        }
    }

    pub(crate) fn jobs_from_source(
        &self,
        source: &CollectionDescription,
        observations: Vec<crate::Observation>,
        read_complete: bool,
    ) -> crate::Result<Self> {
        match self {
            Self::MssqlAgentJobsScope { .. } => {
                let snapshot = MssqlAgentJobsSnapshot::from_source(source, observations)?;
                if !snapshot.is_valid_read(read_complete) {
                    return Err(CollectionStop::InvalidPage.error());
                }
                Ok(Self::AgentJobs { snapshot: Box::new(snapshot), read_complete })
            }
            _ => Err(CollectionStop::InvalidPage.error()),
        }
    }

    pub(crate) fn is_valid_jobs_read(&self) -> bool {
        match self {
            Self::AgentJobs { snapshot, read_complete } => snapshot.is_valid_read(*read_complete),
            _ => false,
        }
    }

    pub(crate) fn jobs_context(&self) -> Option<&NativeReadContext> {
        match self {
            Self::AgentJobs { snapshot, .. } => Some(&snapshot.context),
            _ => None,
        }
    }

    pub(crate) fn is_valid_native_failures_read(&self) -> bool {
        match self {
            Self::ExtendedEvents(s) => s.is_valid(),
            _ => false,
        }
    }

    pub(crate) fn native_failures_count(&self) -> Option<usize> {
        match self {
            Self::ExtendedEvents(s) => Some(s.observations.len()),
            _ => None,
        }
    }

    pub(crate) fn is_operational_health(&self) -> bool {
        false
    }

    pub(crate) fn is_jobs_fact(&self) -> bool {
        matches!(self, Self::AgentJobs { .. })
    }

    pub(crate) fn is_native_failures_fact(&self) -> bool {
        matches!(self, Self::ExtendedEvents(_))
    }

    pub(crate) fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot> {
        None
    }

    pub(crate) fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot> {
        None
    }

    pub(crate) fn render_messages(&mut self) {
        if let Self::IndexedViews(catalog) = self {
            catalog.source.refresh_language();
        }
    }

    pub(crate) fn clear_recorded_text(&mut self) {
        if let Self::IndexedViews(catalog) = self
            && let Some(reason) = catalog.source.reason.as_mut()
        {
            reason.clear_rendered();
        }
    }

    pub(crate) fn singleton_envelope(&self) -> Option<(&str, crate::MeasurementScope)> {
        use crate::{MeasurementScope, source_id};
        match self {
            Self::IndexedViews(_) => Some((source_id::INDEXES, MeasurementScope::Database)),
            Self::ManagedInstanceResources(_) => {
                Some((MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE, MeasurementScope::Server))
            }
            Self::PoolSettings(_) => Some((MSSQL_POOL_SETTINGS_SOURCE, MeasurementScope::Server)),
            Self::SuspectPages(_) => Some((source_id::SUSPECT_PAGES, MeasurementScope::Database)),
            Self::CachedRuntime(_) => Some((CACHED_RUNTIME_READ_SOURCE, MeasurementScope::Database)),
            Self::MemoryClerks(_) => Some((source_id::MEMORY_CLERKS, MeasurementScope::Server)),
            Self::ChangeCapture(_) => Some((MSSQL_CDC_STATUS_SOURCE, MeasurementScope::Database)),
            Self::TempdbMetadataMemory(_) => Some((source_id::TEMPDB_METADATA_MEMORY, MeasurementScope::Server)),
            Self::HyperscaleLogComponents(_) => Some((HYPERSCALE_LOG_COMPONENTS_SOURCE, MeasurementScope::Database)),
            Self::QueryCompilation(_) => Some((source_id::QUERY_COMPILATION, MeasurementScope::Database)),
            Self::AgentJobs { .. } => Some((MSSQL_AGENT_JOBS_SOURCE, MeasurementScope::Server)),
            Self::ExtendedEvents(v) => Some((v.source.as_str(), MeasurementScope::Server)),
            Self::MemoryFailures(v) => Some((v.source.as_str(), v.scope)),
            Self::Storage(_) => Some((source_id::FILE_CAPACITY, MeasurementScope::Database)),
            Self::DatabasePropertiesRead(_) => Some((DATABASE_PROPERTIES_SOURCE, MeasurementScope::Database)),
            Self::PageWaits(_) => Some((source_id::PAGE_WAIT_TARGETS, MeasurementScope::Database)),
            Self::TaskSpaceRead(_) => Some((source_id::TASK_SPACE, MeasurementScope::Server)),
            Self::CompilerAdmission(_) => Some((source_id::COMPILATION_GATEWAYS, MeasurementScope::Server)),
            Self::DatabasePerformanceCounters(_) => Some((source_id::PERFORMANCE_COUNTERS, MeasurementScope::Database)),
            Self::RuntimeFragments(_) => Some((source_id::QUERY_STORE, MeasurementScope::Database)),
            Self::QueryWaitFragments(_) => Some((source_id::QUERY_WAITS, MeasurementScope::Database)),
            _ => None,
        }
    }

    pub(crate) fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition {
        crate::redact::mssql::snapshot::withdraw_for_sharing(self)
    }

    pub(crate) fn redact_for_sharing(
        &mut self,
        grammar: &crate::dialect::GrammarProfile,
        obs_source: &mut crate::SourceId,
        sources: &mut [crate::SourceOutcome],
    ) -> crate::redact::FactShareDisposition {
        crate::redact::mssql::snapshot::redact_for_sharing(self, grammar, obs_source, sources)
    }

    pub(crate) fn is_withheld_replication_fact(&self) -> bool {
        crate::redact::mssql::replication::is_withheld_fact(self)
    }

    pub(crate) fn redact_replication_for_sharing(&mut self) -> crate::Result<()> {
        crate::redact::mssql::replication::redact_fact(self)
    }

    pub(super) fn current_request_statement(&self) -> Option<&crate::telemetry::DefinitionPayload> {
        if let Self::CurrentRequestWork(point) = self { Some(&point.statement) } else { None }
    }

    pub(crate) fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::CurrentRequestWork(point) => point.fits_source_scope(source),
            _ => false,
        }
    }

    pub(crate) fn matches_current_request_work_snapshot(
        &self,
        profile: CurrentRequestWorkProfile,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool {
        match self {
            Self::CurrentRequestWork(point) => {
                profile == CurrentRequestWorkProfile::MssqlRequest && point.matches_result(context, result)
            }
            _ => false,
        }
    }

    pub(crate) fn is_maintenance_progress_sample(&self) -> bool {
        false
    }

    pub(crate) fn fits_maintenance_progress_source(&self, _source: &CollectionDescription) -> bool {
        false
    }

    pub(crate) fn matches_maintenance_progress_snapshot(
        &self,
        _context: &NativeReadContext,
        _result: &FocusedRequestResult,
    ) -> bool {
        false
    }

    pub(crate) fn redact_maintenance_statement(&mut self, _redact_fn: fn(&mut NativeIdentity)) {}

    pub(crate) fn tuning_key(&self) -> String {
        match self {
            Self::MssqlTuningAutomaticOption(v) => format!("option:{}", v.name),
            Self::MssqlTuningRecommendation(v) => {
                tuning_scoped_key(&format!("recommendation:{}", v.name), &v.plan_scope)
            }
            Self::MssqlTuningForcedPlan(v) => {
                tuning_scoped_key(&format!("forced:{}:{}", v.query_id, v.plan_id), &v.plan_scope)
            }
            Self::MssqlTuningQueryHint(v) => tuning_scoped_key(&format!("hint:{}", v.hint_id), &v.scope),
            _ => String::new(),
        }
    }

    pub(crate) fn tuning_attribution_is_complete(&self) -> bool {
        let scope = match self {
            Self::MssqlTuningAutomaticOption(_) => return true,
            Self::MssqlTuningRecommendation(value) => &value.plan_scope,
            Self::MssqlTuningForcedPlan(value) => &value.plan_scope,
            Self::MssqlTuningQueryHint(value) => &value.scope,
            _ => return false,
        };
        scope.is_valid() && *scope != crate::QueryStoreScope::Unknown
    }

    pub(crate) fn is_valid_tuning_fact(&self) -> bool {
        match self {
            Self::MssqlTuningAutomaticOption(option) => valid_tuning_option(option),
            Self::MssqlTuningRecommendation(rec) => valid_tuning_recommendation(rec),
            Self::MssqlTuningForcedPlan(forced) => valid_tuning_forced_plan(forced),
            Self::MssqlTuningQueryHint(hint) => valid_tuning_query_hint(hint),
            _ => false,
        }
    }

    pub(crate) fn redact_tuning(&mut self, grammar: &crate::dialect::GrammarProfile) {
        let payload = match self {
            Self::MssqlTuningRecommendation(v) => &mut v.script,
            Self::MssqlTuningQueryHint(v) => &mut v.hint,
            _ => return,
        };
        if let DefinitionPayload::Available { text, .. } = payload {
            *payload = DefinitionPayload::sql_with_grammar(text, grammar);
        }
    }
}

pub(super) fn native_failures_from_observations(
    source: String,
    observed_from: String,
    observed_until: String,
    resource: Option<SharedResourceIdentity>,
    observations: &[crate::Observation],
) -> crate::Result<MssqlFact> {
    let invalid = || CollectionStop::InvalidPage.error();
    let mut rows = observations
        .iter()
        .map(|obs| match &obs.body {
            crate::ObservationBody::EngineId(crate::facts::EngineFact::Mssql(MssqlFact::MssqlExtendedEvent(row))) => {
                Ok(row.as_ref().clone())
            }
            _ => Err(invalid()),
        })
        .collect::<crate::Result<Vec<_>>>()?;
    rows.sort_by_key(|row| row.position);
    let snapshot = MssqlExtendedEventsSnapshot { source, observed_from, observed_until, resource, observations: rows };
    snapshot.is_valid().then(|| MssqlFact::ExtendedEvents(Box::new(snapshot))).ok_or_else(invalid)
}

pub(super) fn snapshot_question_scope(question: crate::telemetry::SourceReadQuestion) -> Option<super::EngineFact> {
    match question {
        SourceReadQuestion::Mssql(q) => Some(MssqlFact::SourceQuestion(q).into()),
        SourceReadQuestion::ReadableSecondaryRecovery => Some(MssqlFact::ReadableSecondaryRecoveryScope.into()),
        _ => None,
    }
}
