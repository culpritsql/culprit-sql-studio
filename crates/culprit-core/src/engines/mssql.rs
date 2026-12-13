//! SQL Server and Azure SQL.

use super::{
    ExistingIndexAdvice, ExistingIndexChange, MissingWaitEvidence, NativeEngineSpec, OperationalDashboard, key, t,
};
use crate::retained_synthesis::collected_evidence::catalogs;
use culprit_model::SettingChange;
use culprit_mssql::sources::RETAINED_PLANS;
use culprit_mssql_portable as portable;
pub(super) use portable::PRIMARY_PRODUCT;

pub(crate) mod suspect_pages;

pub(super) struct Mssql;

const ARCHIVE_PLACEHOLDERS: &[&str] = crate::source_id::archive_sources![
    culprit_model::coverage::sources::TABLES,
    culprit_model::coverage::sources::INDEXES,
    culprit_model::coverage::sources::COLUMNS,
    culprit_model::coverage::sources::FOREIGN_KEYS,
    culprit_model::coverage::sources::STATISTICS,
    crate::source_id::CONSTRAINTS,
    crate::source_id::CHECK_CONSTRAINTS,
    crate::source_id::OBJECTS,
    crate::source_id::TRIGGERS,
    crate::source_id::PARTITIONS,
    RETAINED_PLANS.name,
    culprit_mssql::agent_jobs::JOBS,
    culprit_mssql::agent_jobs::STEPS,
    culprit_mssql::agent_jobs::HISTORY,
    culprit_mssql::agent_jobs::CONTEXT,
    culprit_mssql::backup_history::SOURCE,
    culprit_mssql::operations::table_memory::MSSQL_TABLE_MEMORY_SOURCE,
    culprit_mssql::columnstore_rowgroups::SOURCE,
    culprit_mssql::operations::full_text_populations::MSSQL_FULL_TEXT_POPULATIONS_SOURCE,
    culprit_mssql::operations::change_feed::MSSQL_CHANGE_FEED_STATUS_SOURCE,
    culprit_mssql::operations::change_feed::MSSQL_CHANGE_FEED_SCANS_SOURCE,
    culprit_mssql::operations::change_feed::MSSQL_CHANGE_FEED_ERRORS_SOURCE,
    culprit_mssql::operations::cdc::MSSQL_CDC_STATUS_SOURCE,
    culprit_mssql::operations::cdc::MSSQL_CDC_SCANS_SOURCE,
    culprit_mssql::operations::cdc::MSSQL_CDC_ERRORS_SOURCE,
    crate::telemetry::MSSQL_MANAGED_INSTANCE_RESOURCES_SOURCE,
    culprit_mssql::resources::numa_nodes::MSSQL_CPU_NODES_SOURCE,
    culprit_mssql::resources::numa_nodes::MSSQL_MEMORY_NODES_SOURCE,
    culprit_mssql::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
    culprit_mssql::resources::instance::INSTANCE_RESOURCES_SOURCE,
    culprit_mssql::resources::processor::MSSQL_CPU_POOLS_SOURCE,
    culprit_mssql::resources::processor::MSSQL_CPU_HISTORY_SOURCE,
    culprit_model::coverage::sources::WORKLOAD,
    crate::source_id::QUERY_STORE,
    culprit_model::coverage::sources::QUERY_WAITS,
    crate::source_id::PLAN_CACHE,
    culprit_model::coverage::sources::QUERY_COSTS,
    crate::source_id::QUERY_COMPILATION,
    culprit_mssql::resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
    culprit_mssql::resources::hyperscale_log_components::HYPERSCALE_LOG_COMPONENTS_SOURCE,
    culprit_mssql::catalog::database_properties::DATABASE_PROPERTIES_SOURCE,
    crate::source_id::QUERY_FAMILIES,
    crate::source_id::PLAN_CACHE_USE,
    crate::source_id::MISSING_INDEXES,
    crate::source_id::FORWARDED_FETCHES,
    crate::source_id::TUNING,
    crate::source_id::INDEX_CONTENTION,
    culprit_mssql::catalog::capture::INDEX_OPERATIONS_SOURCE,
    culprit_model::coverage::sources::SETTINGS,
    crate::source_id::DATABASE_SETTINGS,
    crate::source_id::SCOPED_SETTINGS,
    crate::source_id::SERVER_SETTINGS,
    crate::source_id::QUERY_STORE_SETTINGS,
    crate::source_id::WAITS,
    crate::source_id::WAIT_TOTALS,
    crate::source_id::PROCESSOR_TOPOLOGY,
    crate::source_id::MEMORY_CLERKS,
    crate::source_id::TEMPDB_METADATA_MEMORY,
    crate::source_id::MEMORY_FAILURES,
    crate::source_id::NATIVE_FAILURES,
    crate::source_id::SCHEDULERS,
    crate::source_id::CURRENT_REQUEST_MEMORY,
    crate::source_id::MSSQL_CURRENT_REQUEST_WORK,
    crate::source_id::CURRENT_EXECUTION_PROFILE,
    culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE,
    crate::source_id::CACHE_ENTRY_MEMORY,
    crate::source_id::PAGE_WAIT_TARGETS,
    crate::source_id::TASK_SPACE,
    crate::source_id::PERFORMANCE_COUNTERS,
    crate::source_id::RESOURCES,
    crate::source_id::POOL_RESOURCES,
    crate::source_id::RESOURCE_USE,
    crate::source_id::OPEN_TRANSACTIONS,
    crate::source_id::PENDING_GRANTS,
    crate::source_id::WORKER_QUEUE,
    crate::source_id::COMPILATION_QUEUE,
    crate::source_id::COMPILATION_GATEWAYS,
    crate::source_id::VERSION_STORE,
    crate::source_id::PERSISTENT_VERSION_STORE,
    crate::source_id::TUNING_OPTIONS,
    crate::source_id::TUNING_RECOMMENDATIONS,
    crate::source_id::FORCED_PLANS,
    crate::source_id::QUERY_HINTS,
    crate::source_id::GRANTS,
    crate::source_id::FILE_LATENCY,
    crate::source_id::SESSIONS,
    crate::source_id::LOGINS,
    crate::source_id::REPLICATION,
    crate::source_id::LOG_CAPACITY,
    crate::source_id::FILE_CAPACITY,
    crate::source_id::TEMP_CAPACITY,
    crate::source_id::SEQUENCE_CAPACITY,
    crate::source_id::SUSPECT_PAGES,
    culprit_model::coverage::sources::DEADLOCKS,
];

static PLAN_ANALYSIS_POLICY: culprit_check_kit::engine_policy::PlanAnalysisPolicy =
    culprit_check_kit::engine_policy::PlanAnalysisPolicy {
        advice_downgrade_rules: portable::plan::ADVICE_DOWNGRADE_RULES,
        missing_index_hint_rule: Some(portable::plan::MssqlPlanRule::MissingIndexHint.id()),
        statistics_maintenance_operation: |statement| {
            portable::mssql_statistics_target(statement).map(|_| portable::plan::STATISTICS_MAINTENANCE_OPERATION)
        },
        checks_changed_columns: true,
        ..culprit_check_kit::engine_policy::PlanAnalysisPolicy::DEFAULT
    };

pub(crate) static ANALYSIS_POLICY: culprit_check_kit::engine_policy::EngineAnalysisPolicy =
    culprit_check_kit::engine_policy::EngineAnalysisPolicy {
        id: &portable::ID,
        plan: &PLAN_ANALYSIS_POLICY,
        brief_rules: &portable::BRIEF_RULES,
        non_config_settings: &[culprit_mssql::agent_jobs::query_store::SIZE_MB],
        short_plan_rule_labels: culprit_mssql::plan_labels::SHORT_PLAN_RULE_LABELS,
        connection_detail_signals: &[
            culprit_model::resources::signal_id::SESSION_LENGTH,
            culprit_model::resources::signal_id::POOLED_REUSE,
            culprit_model::resources::signal_id::SESSIONS_ABANDONED,
        ],
    };

impl NativeEngineSpec for Mssql {
    fn apply_native_baselines(
        &self,
        current: &mut crate::SnapshotDraft,
        previous: &mut dyn Iterator<Item = std::borrow::Cow<'_, crate::SnapshotDraft>>,
    ) {
        // Compilation counters are query-global. Use one original read, never a sum of population copies.
        if crate::facts::mssql::query_compilation(current).is_none() {
            return;
        }
        // Keep the retained baseline if the original report was pruned. The view rechecks its authority.
        for prior in previous {
            if let Some(baseline) = crate::telemetry::compilation_baseline_from_snapshot(&prior) {
                current.compilations_before = Some(baseline);
                return;
            }
        }
    }

    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_mssql::sql_lint::CONTRIBUTION
    }

    fn public_evidence_issues(&self, source: &str) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
        culprit_mssql::redact::public_evidence_issues(source)
    }

    fn declares_native_source(&self, source: &str) -> bool {
        source == culprit_mssql::replication::MSSQL_REPLICATION_STATE_SOURCE
            || culprit_mssql::replication::samples::is_topology_source(source)
    }

    fn replica_statuses(&self, role: culprit_model::resources::ReplicaRole) -> super::ReplicaStatuses {
        if role != culprit_model::resources::ReplicaRole::Replica {
            return super::ReplicaStatuses::default();
        }
        super::ReplicaStatuses {
            states: &[
                "NOT SYNCHRONIZING",
                "SYNCHRONIZING",
                "SYNCHRONIZED",
                "REVERTING",
                "INITIALIZING",
                "PENDING",
                "SEEDING",
                "CATCH_UP",
                "SUSPENDED",
            ],
            sync_modes: &["SYNCHRONOUS_COMMIT", "ASYNCHRONOUS_COMMIT", "CONFIGURATION_ONLY"],
            wal_states: &[],
        }
    }

    fn signal_rules(&self) -> &'static [culprit_model::resources::SignalRule] {
        portable::SIGNAL_RULES
    }

    fn plan_rule_labels(&self) -> &'static [culprit_check_kit::plan_rule_labels::RuleLabel] {
        portable::plan::PLAN_RULE_LABELS
    }

    fn synthetic_plan_column_prefixes(&self) -> &'static [&'static str] {
        portable::plan::SYNTHETIC_COLUMN_PREFIXES
    }

    fn evidence_policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_check_kit::evidence::requirements::EvidencePolicy {
            settings_sources: &[
                culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id,
                culprit_mssql::read_sources::query_store::PLAN_CACHE_USE.id,
                culprit_mssql::read_sources::resources::RESOURCE_USE.id,
            ],
            per_node_index_usage_source: None,
        }
    }
    fn prepared_owner_checks<'a>(
        &self,
        source: crate::ResolvedSnapshot<'a>,
        catalog: culprit_checks::indexes::AdmittedCatalog<'a>,
    ) -> culprit_model::error::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        use crate::analysis::checks::mssql::{
            compilation_policy, compile_pressure, compile_queue, heap_table, hot_rows, last_page_insert,
            lock_escalations, log_reuse_blocked, memory_grant, memory_queue, optimizer_checks, storage_capacity,
            sync_stats_refresh, tier_limit,
        };
        let base = catalog.base();
        let mut checks: Vec<_> = optimizer_checks(source, catalog)?.into();
        checks.extend([
            Box::new(heap_table::bind(source, base)) as Box<dyn culprit_check_kit::Check>,
            Box::new(compile_pressure::bind()),
            Box::new(compile_queue::bind(source, base)),
            Box::new(compilation_policy::bind(source, base)),
            Box::new(sync_stats_refresh::bind(source, base)),
            Box::new(tier_limit::bind()),
            Box::new(last_page_insert::bind(source, base)),
            Box::new(log_reuse_blocked::bind(source, base)),
            Box::new(storage_capacity::bind(source, base)),
            Box::new(memory_grant::bind(source, base).0),
            Box::new(memory_queue::bind(source, base)),
            Box::new(hot_rows::bind(source, base)),
            Box::new(lock_escalations::bind(source, base)),
        ]);
        Ok(checks)
    }

    fn key_lookup_rule(&self) -> Option<culprit_model::plan::PlanRuleId> {
        Some(culprit_mssql_portable::plan::MssqlPlanRule::KeyLookups.id())
    }

    fn interval_history_policy(&self) -> culprit_check_kit::recorded_waits::IntervalHistoryPolicy {
        culprit_check_kit::recorded_waits::IntervalHistoryPolicy {
            is_interval_history: |kind| matches!(kind, Some(culprit_model::WorkloadKind::IntervalHistory)),
            chatty_locks_key: Some(culprit_model::catalog_key!("check.chatty_query.locks.query_store")),
            planning_caveat_key: Some(culprit_model::catalog_key!("check.planning_time.caveat.query_store")),
            unstable_verify_key: Some(culprit_model::catalog_key!("check.unstable_query.verify.query_store")),
            unstable_waits_fix_key: Some(culprit_model::catalog_key!("check.unstable_query.fix.query_store_waits")),
            prefers_interval_waits_fix: true,
            interval_window_key: Some(culprit_model::catalog_key!("support.window.query_store_intervals")),
        }
    }

    fn check_plan_warnings(
        &self,
        plan: culprit_plans::insights::PlanInput<'_>,
        query: &crate::QueryStat,
        insights: &[culprit_model::plan::PlanInsight],
        statistics: &[culprit_model::catalog::StatisticsInfo],
        tables: &[culprit_model::catalog::TableStat],
    ) -> culprit_check_kit::plan_warnings::NativeWarnings {
        culprit_mssql::plan_warnings::read(
            plan.wire(),
            &query.id,
            &query.text,
            query.parameters.as_deref(),
            insights,
            statistics,
            tables,
        )
    }

    fn plain_setting_projection(&self) -> Option<super::PlainSettingProjection> {
        Some(crate::telemetry::SettingObservation::to_mssql_setting)
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(catalogs::SqlServerRelations::default())
    }

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        Some(&culprit_mssql::agent_jobs::JOBS_SECTION)
    }

    fn read_committed_snapshot_off(&self, snapshot: &crate::SnapshotDraft) -> bool {
        culprit_mssql::optimizer_requests::read_committed_snapshot_off(crate::analysis::config::value(
            snapshot,
            &["is_read_committed_snapshot_on"],
        ))
    }

    fn optimizer_candidates(
        &self,
        snapshot: &crate::SnapshotDraft,
        engine: culprit_model::engine_access::EngineAccess,
        plans: culprit_model::engine_access::CheckPlans<'_>,
        findings: &std::collections::HashSet<&culprit_model::FindingId>,
    ) -> Vec<culprit_model::reports::advice::IndexCandidate> {
        crate::analysis::checks::mssql::missing_index::advisor::candidates(snapshot, engine, plans, findings)
    }

    fn permits_table_index_advice(&self, snapshot: &crate::SnapshotDraft, schema: &str, table: &str) -> bool {
        crate::analysis::indexes::permits_table_index_advice_in(
            snapshot,
            culprit_portable_roster::engine_ids::MSSQL,
            schema,
            table,
        )
    }

    fn check_contributions(
        &self,
        source: crate::ResolvedSnapshot<'_>,
        origin: culprit_model::SectionProvenance,
    ) -> culprit_model::error::Result<Option<culprit_check_kit::Contributions>> {
        let snapshot = source.wire();
        let access = culprit_model::engine_access::EngineAccess::admitted(source.engine());
        let config_cases = crate::analysis::config::query_store::query_store_contribution(snapshot, access)?;
        let automatic_plan_correction = crate::analysis::tuning::automatic_plan_correction(snapshot)
            .map(|enabled| culprit_check_kit::Contributed::new(origin, enabled));
        Ok(Some(culprit_check_kit::Contributions { config_cases, automatic_plan_correction, ..Default::default() }))
    }

    fn configuration_check<'s>(
        &self,
        snapshot: &'s crate::SnapshotDraft,
        access: culprit_model::engine_access::EngineAccess,
        plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        Ok(Some(Box::new(crate::analysis::checks::mssql::config::MssqlConfigDiagnosis::from_snapshot(
            snapshot, access, plans,
        )?)))
    }

    fn worker_queue(
        &self,
        snapshot: &crate::SnapshotDraft,
        access: culprit_model::engine_access::EngineAccess,
    ) -> Option<culprit_check_kit::worker_queue::WorkerQueue> {
        use crate::analysis::pressure::{app_queries_in, signal};
        use culprit_mssql::worker_queue::{QUALIFYING_WAIT_MS, assess};
        let waiting = signal(snapshot, culprit_model::resources::signal_id::THREADPOOL_WAITING).unwrap_or(0.0);
        let total = signal(snapshot, culprit_model::resources::signal_id::THREADPOOL_WAIT_MS);
        let database_history = snapshot.server.on(culprit_model::platform::Platform::AzureSqlDatabase)
            || app_queries_in(snapshot, access).any(|query| {
                query
                    .observed_wait_ms(culprit_model::waits::WaitClass::Workers)
                    .is_some_and(|wait_ms| wait_ms >= QUALIFYING_WAIT_MS)
            });
        assess(waiting, total, snapshot.pressure.as_ref().and_then(|pressure| pressure.uptime_hours), database_history)
    }

    fn stale_statistics(&self, snapshot: &crate::SnapshotDraft) -> Vec<culprit_check_kit::statistics::StaleStatistics> {
        let level = snapshot.setting("compatibility_level").and_then(|setting| setting.value.trim().parse().ok());
        culprit_mssql::stale_statistics::assess(&snapshot.statistics, level, |schema, table| {
            snapshot.table(schema, table).and_then(|table| table.rows)
        })
    }

    fn automatic_statistics_updates(&self, snapshot: &crate::SnapshotDraft) -> bool {
        culprit_mssql::stale_statistics::automatic_updates(
            snapshot.setting("is_auto_update_stats_on").map(|setting| setting.value.as_str()),
        )
    }

    fn supplies_setting_evidence(&self, setting: &crate::telemetry::SettingObservation, subject: &str) -> bool {
        setting.mssql_settings_catalog().is_some_and(|catalog| {
            culprit_mssql::config_check::subjects::includes_field(subject, catalog, &setting.name)
        })
    }

    fn recognizes_public_setting(&self, scope: &str, name: &str) -> bool {
        culprit_mssql::catalog::settings::recognizes_public_setting(scope, name)
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        Some(&culprit_mssql_portable::PROFILE)
    }

    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
    fn archive_retained_plan_source(&self) -> Option<culprit_model::Source> {
        Some(RETAINED_PLANS)
    }
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::{SnapshotOptIn::*, source_id};
        use culprit_mssql::{
            agent_jobs::{
                CONTEXT as MSSQL_AGENT_CONTEXT_SOURCE, HISTORY as MSSQL_AGENT_HISTORY_SOURCE,
                JOBS as MSSQL_AGENT_JOBS_SOURCE, STEPS as MSSQL_AGENT_STEPS_SOURCE,
            },
            resources::instance::INSTANCE_RESOURCES_SOURCE,
        };

        match opt_in {
            SharedResources => &[source_id::MEMORY_CLERKS, source_id::SCHEDULERS, INSTANCE_RESOURCES_SOURCE],
            RequestMemory => &[source_id::CURRENT_REQUEST_MEMORY],
            SessionMemory => &[],
            PageWaitTargets => &[source_id::PAGE_WAIT_TARGETS],
            TaskSpace => &[source_id::TASK_SPACE],
            MemoryFailures => &[source_id::MEMORY_FAILURES],
            NativeFailures => &[
                source_id::NATIVE_FAILURES,
                MSSQL_AGENT_JOBS_SOURCE,
                MSSQL_AGENT_STEPS_SOURCE,
                MSSQL_AGENT_HISTORY_SOURCE,
                MSSQL_AGENT_CONTEXT_SOURCE,
            ],
        }
    }

    fn snapshot_opt_in_has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
        use crate::{SnapshotOptIn::*, facts::mssql};
        match opt_in {
            RequestMemory => {
                snapshot.pressure.as_ref().is_some_and(|pressure| pressure.native.request_memory.is_some())
            }
            PageWaitTargets => mssql::page_waits(snapshot).is_some(),
            TaskSpace => mssql::task_space(snapshot).is_some(),
            MemoryFailures => mssql::memory_failures(snapshot).is_some(),
            NativeFailures => mssql::extended_events(snapshot).is_some() || mssql::agent_jobs(snapshot).is_some(),
            SharedResources => {
                let answers = |source: &str| self.snapshot_opt_in_sources(SharedResources).contains(&source);
                snapshot
                    .pressure
                    .as_ref()
                    .and_then(|pressure| pressure.native.instance_resources.as_deref())
                    .is_some_and(|read| answers(&read.source.source) && read.is_valid())
                    || mssql::memory_clerks(snapshot).is_some_and(|read| {
                        read.description.target.engine() == snapshot.server.engine
                            && read.memory_clerk_source().is_ok_and(|coverage| answers(&coverage.source))
                    })
            }
            SessionMemory => false,
        }
    }

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        Some(culprit_mssql::catalog::EDITOR_CATALOG)
    }

    fn commit_counter_kind(
        &self,
        source: &str,
        set: &culprit_model::native_counters::NativeCounterSet,
        counter: &culprit_model::native_counters::NativeCounterSample,
    ) -> Option<crate::CommitPipelineCounterKind> {
        commit_pipeline::counter_kind(source, set, counter)
    }

    fn commit_wait_stage(&self, native_type: &str) -> Option<crate::CommitPipelineStage> {
        commit_pipeline::wait_stage(native_type).or_else(|| match self.native_wait_mechanism(native_type) {
            Some(culprit_model::waits::WaitMechanism::LogRateGovernance(component)) => {
                Some(crate::CommitPipelineStage::RateGovernance { component: Some(component) })
            }
            _ => None,
        })
    }

    fn statistics_storage_warning(
        &self,
        settings: &[culprit_model::catalog::Setting],
    ) -> Option<culprit_model::i18n::Message> {
        culprit_mssql::agent_jobs::query_store::storage_warning(settings)
    }

    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: culprit_model::reports::dashboard::TileStatus::Good,
            empty_message: key!("view.dashboard.replication.none_mssql"),
        }
    }

    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::WaitCounters
    }

    fn normalize_native_settings_version(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        raw_version: &str,
    ) -> Option<String> {
        use crate::telemetry::NativeSettingsFormat;
        use std::ops::RangeInclusive;
        // SQL Server 2016 (13) through SQL Server 2025 (17); Azure SQL Managed Instance starts at v12 (12).
        const SUPPORTED_MSSQL_SETTINGS_MAJOR: RangeInclusive<u32> = 13..=17;
        const SUPPORTED_MANAGED_INSTANCE_SETTINGS_MAJOR: RangeInclusive<u32> = 12..=17;
        let major = raw_version.parse::<u32>().ok().filter(|n| n.to_string() == raw_version)?;
        match format {
            NativeSettingsFormat::MssqlSettings => {
                SUPPORTED_MSSQL_SETTINGS_MAJOR.contains(&major).then(|| format!("{major}.0"))
            }
            NativeSettingsFormat::AzureSqlManagedInstanceSettings => {
                SUPPORTED_MANAGED_INSTANCE_SETTINGS_MAJOR.contains(&major).then(|| format!("{major}.0"))
            }
            _ => None,
        }
    }

    fn client_result_output_wait_type(&self) -> Option<&'static str> {
        Some(culprit_mssql::activity::waits::CLIENT_RESULT_OUTPUT_WAIT)
    }

    fn focused_lock_guidance(
        &self,
        head: &culprit_model::ActivityKey,
        wait_type: &str,
        lock: &crate::blocking::LockWait,
    ) -> Option<(culprit_model::i18n::Message, culprit_model::i18n::Message)> {
        culprit_mssql::activity::locks::focused_lock_guidance(head, wait_type, lock, |native| match native {
            crate::blocking::NativeLockEvidence::MssqlObject(point) => Some(point.as_ref()),
            _ => None,
        })
    }

    fn native_wait_mechanism(&self, native_type: &str) -> Option<culprit_model::waits::WaitMechanism> {
        culprit_mssql::activity::waits::mechanism(native_type)
    }

    fn native_wait_class(&self, native_type: &str) -> Option<culprit_model::waits::WaitClass> {
        culprit_mssql::activity::waits::native_class(native_type)
    }

    fn requires_local_catalog_owner_without_incarnation(&self) -> bool {
        true
    }

    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        match mssql_widening(change) {
            Ok(advice) => advice,
            Err(_) => change.separate_index(|| t!("view.plan_advice.index.definitions_unavailable")),
        }
    }

    fn wait_report_notes(
        &self,
        snapshot: &crate::SnapshotDraft,
        scope: culprit_model::waits::WaitScope,
        _io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        use culprit_model::coverage::SourceState::{Collected, Empty, Unavailable};

        if scope != culprit_model::waits::WaitScope::SinceStartup {
            return Vec::new();
        }
        let totals = if snapshot.server.platform().is_some_and(|p| p.is_azure_sql_database()) {
            t!("view.waits.query_store.database_totals")
        } else {
            t!("view.waits.query_store.totals")
        };
        let state = snapshot.setting("query_store_options.actual_state_desc").map(|s| s.value.to_ascii_uppercase());
        let mode = state.as_deref().and_then(QueryStoreReadMode::from_native);
        let options = snapshot.source_outcome(crate::source_id::QUERY_STORE_SETTINGS);
        let saved_reason = |source: &culprit_model::coverage::SourceOutcome| {
            source.reason.as_ref().map(|reason| reason.message().render())
        };
        let azure = snapshot.server.platform().is_some_and(|p| p.is_azure_sql());
        let major: u32 = snapshot.server.version.split('.').next().and_then(|v| v.parse().ok()).unwrap_or(0);
        let sentences = if let Some(source) = options.filter(|source| source.state == Unavailable) {
            let reason = saved_reason(source).unwrap_or_else(|| t!("provider.mssql.capability.query_store_options"));
            vec![totals, reason]
        } else if !azure && major > 0 && major < 14 {
            vec![totals, t!("view.waits.query_store.old_version", product = &snapshot.server.product)]
        } else if state.as_deref() == Some("OFF") {
            let sql = "ALTER DATABASE CURRENT SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE, WAIT_STATS_CAPTURE_MODE = ON);";
            vec![totals, t!("view.waits.query_store.off", sql = sql)]
        } else if mode.is_none() {
            let reason = match state {
                Some(native) => t!("provider.mssql.capability.query_store_state", state = &native, native = &native),
                None => t!("provider.mssql.capability.query_store_options"),
            };
            vec![totals, reason]
        } else {
            let capture = snapshot.setting("query_store_options.wait_stats_capture_mode_desc");
            match capture.map(|setting| setting.value.to_ascii_uppercase()).as_deref() {
                Some("ON") => match snapshot.source_outcome(culprit_model::coverage::sources::QUERY_WAITS) {
                    Some(source) if matches!(source.state, Collected | Empty) => {
                        vec![t!("view.waits.query_store.no_waits"), totals]
                    }
                    Some(source) if let Some(reason) = saved_reason(source) => vec![totals, reason],
                    _ => vec![totals],
                },
                Some("OFF") if mode == Some(QueryStoreReadMode::ReadCaptureSecondary) => {
                    vec![totals, t!("common.query_store.primary_configuration")]
                }
                Some("OFF") => {
                    let sql = "ALTER DATABASE CURRENT SET QUERY_STORE (WAIT_STATS_CAPTURE_MODE = ON);";
                    vec![
                        t!("view.waits.query_store.not_capturing"),
                        totals,
                        t!("view.waits.query_store.turn_on", sql = sql),
                    ]
                }
                _ => {
                    let reason =
                        options.and_then(saved_reason).unwrap_or_else(|| t!("provider.mssql.query_waits.not_captured"));
                    vec![totals, reason]
                }
            }
        };
        vec![sentences.join(" ")]
    }
}

use culprit_mssql::query_store::QueryStoreReadMode;

mod commit_pipeline;

fn mssql_widening(change: &ExistingIndexChange<'_>) -> culprit_model::error::Result<ExistingIndexAdvice> {
    use culprit_model::SqlIdent;
    use culprit_mssql::index_widening::{
        ExistingIndex, IndexFilter, IndexKey, IndexTarget, WideningDecision, assess_widening,
    };

    let index = change.index;
    let schema = SqlIdent::new(&index.schema)?;
    let table = SqlIdent::new(&index.table)?;
    let name = SqlIdent::new(&index.name)?;
    let target = IndexTarget { schema: &schema, table: &table, name: &name };
    let keys = index
        .columns
        .iter()
        .map(|key| {
            let (column, descending) = key.strip_suffix(" DESC").map_or((key.as_str(), false), |column| (column, true));
            Ok(IndexKey { column: SqlIdent::new(column)?, descending })
        })
        .collect::<culprit_model::error::Result<Vec<_>>>()?;
    let identifiers =
        |names: &[String]| names.iter().map(SqlIdent::new).collect::<culprit_model::error::Result<Vec<_>>>();
    let includes = identifiers(&index.include)?;
    let requested = identifiers(change.requested)?;
    let existing = ExistingIndex {
        target,
        keys: &keys,
        includes: &includes,
        filter: index.filter.as_deref().map_or(IndexFilter::Unfiltered, IndexFilter::CatalogPredicate),
        unique: index.is_unique,
        clustered: index.is_clustered,
        primary_key: index.is_primary_key,
        disabled: index.is_disabled,
        size_bytes: index.size_bytes,
    };
    Ok(match assess_widening(change.admitted_server(), &existing, &requested)? {
        WideningDecision::Applicable(assessment) => ExistingIndexAdvice::Applicable(assessment.word()),
        WideningDecision::Refused(refusal) => ExistingIndexAdvice::Refused(refusal.word(target, &requested)),
    })
}

#[cfg(test)]
mod posture_tests {
    use culprit_mssql::catalog::database_properties::integrity_check_age_days;
    use culprit_mssql::catalog::database_properties::{
        DatabasePropertiesObservation, DatabasePropertyCode, MssqlDatabaseReplicaRole, MssqlDatabaseReplicaRoleSource,
    };

    fn sample_properties() -> DatabasePropertiesObservation {
        DatabasePropertiesObservation {
            database: "orders".into(),
            native_database_id: "7".into(),
            catalog_database_id: "7".into(),
            catalog_created_without_offset: Some("2025-01-01T00:00:00".into()),
            local_replica_role: Some(MssqlDatabaseReplicaRole::NotInAvailabilityGroup {
                observed_at: "2026-03-20T12:00:00Z".into(),
            }),
            observed_at: "2026-03-20T12:00:00Z".into(),
            catalog_state: DatabasePropertyCode { code: Some(0), description: Some("ONLINE".into()) },
            user_access: DatabasePropertyCode { code: Some(0), description: Some("MULTI_USER".into()) },
            updateability: Some("READ_WRITE".into()),
            catalog_read_only: Some(false),
            in_standby: Some(false),
            collation: None,
            compatibility_level: Some(160),
            snapshot_isolation: DatabasePropertyCode { code: None, description: None },
            read_committed_snapshot: None,
            auto_shrink: None,
            auto_create_statistics: None,
            auto_update_statistics: None,
            auto_update_statistics_async: None,
            forced_parameterization: None,
            query_store_enabled: None,
            broker_enabled: None,
            page_verify: DatabasePropertyCode { code: Some(2), description: Some("CHECKSUM".into()) },
            recovery_model: DatabasePropertyCode { code: Some(1), description: Some("FULL".into()) },
            delayed_durability: DatabasePropertyCode { code: None, description: None },
            containment: DatabasePropertyCode { code: None, description: None },
            encrypted: None,
            ledger_enabled: None,
            change_feed_enabled: None,
            published: None,
            subscribed: None,
            merge_published: None,
            distributor: None,
            accelerated_recovery_enabled: None,
            last_good_checkdb_without_offset: Some("2026-02-18T12:00:00".into()),
            target_recovery_time_seconds: Some(60),
        }
    }

    #[test]
    fn mssql_integrity_check_skips_azure_sql_db_and_replicas_and_handles_never_checked_databases() {
        let props = sample_properties();
        assert!(integrity_check_age_days(&props, true).is_none(), "Azure SQL DB must stay None");

        let mut secondary = props.clone();
        secondary.local_replica_role = Some(MssqlDatabaseReplicaRole::LocalAvailabilityGroup {
            source: MssqlDatabaseReplicaRoleSource::HadrDatabaseReplicaStates,
            observed_at: "2026-03-20T12:00:00Z".into(),
            replica_id: "11111111-2222-3333-4444-555555555555".into(),
            group_database_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            is_primary: Some(false),
        });
        assert!(integrity_check_age_days(&secondary, false).is_none());

        let age = integrity_check_age_days(&props, false).unwrap();
        assert!(age > 29.0 && age < 30.0);

        let mut never_checked_young = props.clone();
        never_checked_young.last_good_checkdb_without_offset = Some("1900-01-01T00:00:00".into());
        never_checked_young.catalog_created_without_offset = Some("2026-03-15T12:00:00".into());
        assert!(integrity_check_age_days(&never_checked_young, false).is_none());

        let mut never_checked_old = props;
        never_checked_old.last_good_checkdb_without_offset = Some("1900-01-01T00:00:00".into());
        assert!(integrity_check_age_days(&never_checked_old, false).unwrap() > 400.0);
    }
}
