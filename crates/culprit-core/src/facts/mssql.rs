//! SQL Server native facts (`MssqlFact`).

mod investigations;
pub use investigations::PageWaitTargetCapture;
mod snapshot;
mod telemetry;
pub use snapshot::*;

use crate::operations::MemoryFailureSnapshot;
use crate::telemetry::*;
/// Host instantiation of the SQL Server catalogue. The owner defines the wire cases.
pub type MssqlFact = culprit_mssql::facts::MssqlFact<
    ActivityRequestMemoryFocusResult,
    RecordedOperationalRead,
    RecordedManagedInstanceResourceRead,
    RecordedPoolSettingsRead,
    CachedRuntimeRead,
    CapturedOperationalRead,
    RecordedChangeCaptureHistories,
    CompilationSnapshot,
    MssqlAgentJobsSnapshot,
    CleanupSnapshot,
    StorageRead,
    DatabasePropertiesRead,
    PageWaitSnapshot,
    TaskSpaceSnapshot,
    CompilerAdmissionSnapshot,
    RecordedPerformanceCounters,
    RecordedQueryHistoryRead,
    MssqlDatabaseFile,
    DatabasePropertiesObservation,
    MssqlInstanceResourceObservation,
    MssqlWorkerStarvationPoint,
    MssqlCurrentExecutionProfilePoint,
    MssqlAgentJob,
    MssqlAgentStep,
    MssqlAgentHistory,
    MssqlAgentContext,
    StatementGrantStatistics,
    MssqlCacheEntryMemory,
    MssqlQueryCompilation,
    CachedStatementRuntime,
    CompilerWaiterObservation,
    PageWaitObservation,
    PageWaitWriterObservation,
    PageTaskHolderObservation,
    TaskSpaceObservation,
    ExecutionGrantObservation,
    FileIoCounters,
    MssqlReadableSecondaryRecoveryPoint,
    MssqlCurrentRequestWorkObservation,
    NativeTuningRecommendation,
    NativeForcedPlan,
    NativeQueryHint,
    MssqlCachedDefinition,
    MssqlRetainedPlanDefinition,
    AvailabilityReplicaSample,
    GeoReplicationSample,
    MssqlAzureReplicaState,
    MssqlSessionReadWork,
    MssqlReadableResourceHistory,
    MssqlAgentJobsMetadata,
    CacheEntryMemoryFocus,
    MssqlPoolCurrentAuthority,
    MssqlPoolSettingsMembership,
    ActivityWaitFocusResult,
    PageTaskHolderFocus,
    PageWaitWriterFocus,
    ActivityCompilationAdmissionFocusResult,
    ActivityRequestSelector,
>;

pub(crate) trait MssqlHostFact {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion>;
    fn recovery_reader(
        &self,
        source: &CollectionDescription,
    ) -> Option<(FocusedRequestMembership, &ActivityObservation)>;
    fn as_cluster_health(&self) -> Option<&crate::operations::ClusterHealth>;
    fn as_multixact(&self) -> Option<&crate::operations::FreezeAge>;
    fn as_file_health(&self) -> Option<&crate::operations::SqliteFileHealth>;
    fn is_valid_sample(&self) -> bool;
    fn matches_sample_key(&self, key: &str) -> bool;
    fn matches_sample_source(&self, source: &str) -> bool;
    fn redact_sample(&mut self, profile: &crate::Profile);
    fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>>;
    fn jobs_from_source(
        &self,
        source: &CollectionDescription,
        observations: Vec<crate::Observation>,
        read_complete: bool,
    ) -> crate::Result<Self>;
    fn is_valid_jobs_read(&self) -> bool;
    fn jobs_context(&self) -> Option<&NativeReadContext>;
    fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot>;
    fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot>;
    fn render_messages(&mut self);
    fn clear_recorded_text(&mut self);
    fn singleton_envelope(&self) -> Option<(&str, crate::MeasurementScope)>;
    fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition;
    fn redact_for_sharing(
        &mut self,
        grammar: &crate::dialect::GrammarProfile,
        obs_source: &mut crate::SourceId,
        sources: &mut [crate::SourceOutcome],
    ) -> crate::redact::FactShareDisposition;
    fn is_withheld_replication_fact(&self) -> bool;
    fn redact_replication_for_sharing(&mut self) -> crate::Result<()>;
    fn current_request_statement(&self) -> Option<&crate::telemetry::DefinitionPayload>;
    fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool;
    fn matches_current_request_work_snapshot(
        &self,
        profile: CurrentRequestWorkProfile,
        context: &NativeReadContext,
        result: &FocusedRequestResult,
    ) -> bool;
    fn is_maintenance_progress_sample(&self) -> bool;
    fn fits_maintenance_progress_source(&self, _source: &CollectionDescription) -> bool;
    fn matches_maintenance_progress_snapshot(
        &self,
        _context: &NativeReadContext,
        _result: &FocusedRequestResult,
    ) -> bool;
    fn redact_maintenance_statement(&mut self, _redact_fn: fn(&mut NativeIdentity));
    fn tuning_key(&self) -> String;
    fn tuning_attribution_is_complete(&self) -> bool;
    fn is_valid_tuning_fact(&self) -> bool;
    fn redact_tuning(&mut self, grammar: &crate::dialect::GrammarProfile);
}

impl MssqlHostFact for MssqlFact {
    fn captured_question(&self) -> Option<crate::telemetry::SourceReadQuestion> {
        match self {
            Self::SourceQuestion(question) => Some(SourceReadQuestion::Mssql(*question)),
            Self::ReadableSecondaryRecoveryScope => Some(SourceReadQuestion::ReadableSecondaryRecovery),
            _ => None,
        }
    }

    fn recovery_reader(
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

    fn as_cluster_health(&self) -> Option<&crate::operations::ClusterHealth> {
        None
    }

    fn as_multixact(&self) -> Option<&crate::operations::FreezeAge> {
        None
    }

    fn as_file_health(&self) -> Option<&crate::operations::SqliteFileHealth> {
        None
    }

    fn is_valid_sample(&self) -> bool {
        match self {
            Self::MssqlDatabaseFile(file) => file.is_valid(),
            Self::DatabaseProperties(point) => point.is_valid(),
            Self::MssqlInstanceResources(point) => point.is_valid(),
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

    fn matches_sample_key(&self, key: &str) -> bool {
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

    fn matches_sample_source(&self, source: &str) -> bool {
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

    fn redact_sample(&mut self, profile: &crate::Profile) {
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

    fn definition_fields(&self, prefix: &str) -> Vec<DefinitionReference<'_>> {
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

    fn jobs_from_source(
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

    fn is_valid_jobs_read(&self) -> bool {
        match self {
            Self::AgentJobs { snapshot, read_complete } => snapshot.is_valid_read(*read_complete),
            _ => false,
        }
    }

    fn jobs_context(&self) -> Option<&NativeReadContext> {
        match self {
            Self::AgentJobs { snapshot, .. } => Some(&snapshot.context),
            _ => None,
        }
    }

    fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot> {
        None
    }

    fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot> {
        None
    }

    fn render_messages(&mut self) {
        if let Self::IndexedViews(catalog) = self {
            catalog.source.refresh_language();
        }
    }

    fn clear_recorded_text(&mut self) {
        if let Self::IndexedViews(catalog) = self
            && let Some(reason) = catalog.source.reason.as_mut()
        {
            reason.clear_rendered();
        }
    }

    fn singleton_envelope(&self) -> Option<(&str, crate::MeasurementScope)> {
        use crate::{MeasurementScope, source_id};
        match self {
            Self::IndexedViews(_) => Some((source_id::INDEXES, MeasurementScope::Database)),
            Self::ManagedInstanceResources(_) => {
                Some((MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE, MeasurementScope::Server))
            }
            Self::PoolSettings(_) => Some((MSSQL_POOL_SETTINGS_SOURCE, MeasurementScope::Server)),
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

    fn withdraw_for_sharing(&mut self) -> crate::redact::FactShareDisposition {
        crate::redact::mssql::snapshot::withdraw_for_sharing(self)
    }

    fn redact_for_sharing(
        &mut self,
        grammar: &crate::dialect::GrammarProfile,
        obs_source: &mut crate::SourceId,
        sources: &mut [crate::SourceOutcome],
    ) -> crate::redact::FactShareDisposition {
        crate::redact::mssql::snapshot::redact_for_sharing(self, grammar, obs_source, sources)
    }

    fn is_withheld_replication_fact(&self) -> bool {
        crate::redact::mssql::replication::is_withheld_fact(self)
    }

    fn redact_replication_for_sharing(&mut self) -> crate::Result<()> {
        crate::redact::mssql::replication::redact_fact(self)
    }

    fn current_request_statement(&self) -> Option<&crate::telemetry::DefinitionPayload> {
        if let Self::CurrentRequestWork(point) = self { Some(&point.statement) } else { None }
    }

    fn fits_current_request_work_source(&self, source: &CollectionDescription) -> bool {
        match self {
            Self::CurrentRequestWork(point) => point.fits_source_scope(source),
            _ => false,
        }
    }

    fn matches_current_request_work_snapshot(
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

    fn is_maintenance_progress_sample(&self) -> bool {
        false
    }

    fn fits_maintenance_progress_source(&self, _source: &CollectionDescription) -> bool {
        false
    }

    fn matches_maintenance_progress_snapshot(
        &self,
        _context: &NativeReadContext,
        _result: &FocusedRequestResult,
    ) -> bool {
        false
    }

    fn redact_maintenance_statement(&mut self, _redact_fn: fn(&mut NativeIdentity)) {}

    fn tuning_key(&self) -> String {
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

    fn tuning_attribution_is_complete(&self) -> bool {
        let scope = match self {
            Self::MssqlTuningAutomaticOption(_) => return true,
            Self::MssqlTuningRecommendation(value) => &value.plan_scope,
            Self::MssqlTuningForcedPlan(value) => &value.plan_scope,
            Self::MssqlTuningQueryHint(value) => &value.scope,
            _ => return false,
        };
        scope.is_valid() && *scope != crate::QueryStoreScope::Unknown
    }

    fn is_valid_tuning_fact(&self) -> bool {
        match self {
            Self::MssqlTuningAutomaticOption(option) => valid_tuning_option(option),
            Self::MssqlTuningRecommendation(rec) => valid_tuning_recommendation(rec),
            Self::MssqlTuningForcedPlan(forced) => valid_tuning_forced_plan(forced),
            Self::MssqlTuningQueryHint(hint) => valid_tuning_query_hint(hint),
            _ => false,
        }
    }

    fn redact_tuning(&mut self, grammar: &crate::dialect::GrammarProfile) {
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
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(MssqlFact::MssqlExtendedEvent(row))) => {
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

mod report_projection;

pub(crate) use report_projection::MssqlReportFact;
pub(crate) use telemetry::MssqlCaptureFact;
pub use telemetry::{
    cache_entry_memory_selection, columnstore_rowgroups_selection, full_text_populations_selection,
    page_task_holders_selection, page_wait_tasks_selection, page_wait_writers_selection,
    resource_pool_settings_selection, resource_pool_settings_selector, table_memory_selection,
};
