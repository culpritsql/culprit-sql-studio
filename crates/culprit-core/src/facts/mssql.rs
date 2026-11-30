//! SQL Server native facts (`MssqlFact`).

mod snapshot;
pub use snapshot::*;

use crate::operations::MemoryFailureSnapshot;
use crate::telemetry::*;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Closed catalog of SQL Server facts across live scans, captures, object definitions, replication, and scopes.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum MssqlFact {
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

    // Object-definition, replication, and session-accounting facts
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
}

impl MssqlFact {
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
            Self::MssqlCleanupHorizon(_) | Self::MssqlPersistentVersionStore(_) => return true,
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
            _ => self.is_valid_sample(),
        }
    }

    pub(crate) fn redact_sample(&mut self, engine: crate::Engine) {
        match self {
            Self::CompilerWaiter(waiter) => waiter.request.redact(engine),
            Self::PageWait(obs) => obs.redact(engine),
            Self::PageWaitWriters(obs) => obs.redact(engine),
            Self::PageTaskHolders(obs) => obs.redact(engine),
            Self::TaskSpace(obs) => obs.redact(engine),
            Self::MssqlWorkerStarvation(point) => {
                for request in &mut point.requests {
                    request.observation.redact(engine);
                }
            }
            Self::MssqlIndex(index) => index.redact(engine),
            Self::MssqlExtendedEvent(obs) => obs.redact(),
            Self::MssqlCacheEntryMemory(entry) => entry.redact(engine),
            Self::MssqlCurrentExecutionProfile(point) => point.redact(),
            Self::MssqlStatementGrants(grants) => {
                if let DefinitionPayload::Available { text, .. } = &grants.statement {
                    grants.statement = DefinitionPayload::sql(text, engine);
                }
            }
            Self::MssqlQueryCompilation(compilation) => {
                if let DefinitionPayload::Available { text, .. } = &compilation.statement {
                    compilation.statement = DefinitionPayload::sql(text, engine);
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
            _ => Vec::new(),
        }
    }
}
