//! PostgreSQL, including the managed services (RDS, Aurora, Azure, Cloud SQL).

use super::{
    EditorCatalogQueries, ExistingIndexAdvice, ExistingIndexChange, MissingWaitEvidence, NativeEngineSpec,
    OperationalDashboard, SettingChange, key, t,
};
use crate::retained_synthesis::collected_evidence::catalogs;

use culprit_postgres_portable as portable;
pub(super) use portable::PRIMARY_PRODUCT;

pub(super) mod sql_lint;

pub(super) struct Postgres;

pub(super) const EDITOR_CATALOG: EditorCatalogQueries = EditorCatalogQueries {
    columns: culprit_postgres_knowledge::family::catalog::EDITOR_COLUMNS,
    databases: culprit_postgres_knowledge::family::catalog::EDITOR_DATABASES,
    supplemental: None,
};

const ARCHIVE_PLACEHOLDERS: &[&str] = crate::source_id::archive_sources![
    crate::source_id::TABLES,
    crate::source_id::INDEXES,
    crate::source_id::COLUMNS,
    crate::source_id::FOREIGN_KEYS,
    crate::source_id::TABLE_STORAGE,
    crate::source_id::CONSTRAINTS,
    crate::source_id::TIMESCALE_HYPERTABLES,
    crate::source_id::TIMESCALE_CHUNKS,
    crate::source_id::TIMESCALE_INDEXES,
    crate::telemetry::TIMESCALE_JOBS_SOURCE,
    crate::telemetry::TIMESCALE_JOB_RUNS_SOURCE,
    crate::telemetry::TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
    crate::source_id::WORKLOAD,
    crate::source_id::QUERY_COSTS,
    crate::source_id::SETTINGS,
    crate::source_id::ADVICE_SETTINGS,
    crate::source_id::SHARED_MEMORY_ALLOCATIONS,
    crate::source_id::READABLE_SECONDARY_RECOVERY,
    crate::source_id::DATABASE_STATS,
    crate::source_id::CHECKPOINTS,
    crate::source_id::OPEN_TRANSACTIONS,
    crate::source_id::CLEANUP_SLOTS,
    crate::source_id::CLEANUP_PREPARED,
    crate::source_id::FILE_LATENCY,
    crate::source_id::SESSIONS,
    crate::source_id::REPLICATION,
    crate::source_id::SEQUENCE_CAPACITY,
    crate::source_id::MULTIXACTS,
    crate::source_id::ARCHIVER,
    crate::source_id::SUBSCRIPTION_ERRORS,
    crate::source_id::STANDBY_CONFLICTS,
];

static PLAN_ANALYSIS_POLICY: culprit_check_kit::engine_policy::PlanAnalysisPolicy =
    culprit_check_kit::engine_policy::PlanAnalysisPolicy {
        hypertable_chunk_table_kind: Some(portable::CHUNK_TABLE_KIND),
        ..culprit_check_kit::engine_policy::PlanAnalysisPolicy::DEFAULT
    };

pub(super) const SHORT_PLAN_RULE_LABELS: &[culprit_check_kit::plan_rule_labels::RuleLabel] = &[
    (
        culprit_model::plan::PlanRuleId::from_static("heap-fetches"),
        culprit_model::catalog_key!("view.dashboard.plans.rule.heap_fetches"),
    ),
    (
        culprit_model::plan::PlanRuleId::from_static("lossy-bitmap"),
        culprit_model::catalog_key!("view.dashboard.plans.rule.lossy_bitmap"),
    ),
    (
        culprit_model::plan::PlanRuleId::from_static("workers-short"),
        culprit_model::catalog_key!("view.dashboard.plans.rule.workers_short"),
    ),
    (culprit_model::plan::PlanRuleId::from_static("jit"), culprit_model::catalog_key!("view.dashboard.plans.rule.jit")),
];

pub(crate) static ANALYSIS_POLICY: culprit_check_kit::engine_policy::EngineAnalysisPolicy =
    culprit_check_kit::engine_policy::EngineAnalysisPolicy {
        id: &portable::ID,
        plan: &PLAN_ANALYSIS_POLICY,
        brief_rules: &portable::BRIEF_RULES,
        non_config_settings: &["datfrozenxid_age", "pg_stat_statements.dealloc"],
        short_plan_rule_labels: SHORT_PLAN_RULE_LABELS,
        connection_detail_signals: &[crate::signal_id::SESSION_LENGTH, crate::signal_id::SESSIONS_ABANDONED],
    };

impl NativeEngineSpec for Postgres {
    fn sql_lint_contribution(&self) -> &'static culprit_checks::sql_lint::SqlLintContribution {
        &sql_lint::CONTRIBUTION
    }

    fn fix_refreshes_statistics(&self) -> Option<fn(&str, &culprit_model::dialect::GrammarProfile) -> bool> {
        Some(sql_lint::vacuum_refreshes_statistics)
    }

    fn public_evidence_issues(&self, source: &str) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
        culprit_postgres_knowledge::redact::public_evidence_issues(source)
    }

    fn declares_native_source(&self, source: &str) -> bool {
        culprit_postgres_knowledge::retention::declares_source(source)
            || culprit_postgres_knowledge::replication::declares_source(source)
    }

    fn transaction_states(&self) -> &'static [&'static str] {
        &[
            "active",
            "idle",
            "idle in transaction",
            "idle in transaction (aborted)",
            "fastpath function call",
            "disabled",
        ]
    }

    fn declares_replication_counter(&self, key: &str, native_name: &str) -> bool {
        culprit_postgres_knowledge::replication::declares_counter(key, native_name)
    }

    fn replica_statuses(&self, role: crate::ReplicaRole) -> super::ReplicaStatuses {
        match role {
            crate::ReplicaRole::Slot => super::ReplicaStatuses {
                states: &[],
                sync_modes: &["logical", "physical"],
                wal_states: &["reserved", "extended", "unreserved", "lost"],
            },
            crate::ReplicaRole::Replica | crate::ReplicaRole::ThisServer => super::ReplicaStatuses {
                states: &[
                    "startup",
                    "catchup",
                    "streaming",
                    "backup",
                    "stopping",
                    "starting",
                    "waiting",
                    "restarting",
                    "stopped",
                ],
                sync_modes: &["async", "potential", "sync", "quorum"],
                wal_states: &[],
            },
        }
    }

    fn signal_rules(&self) -> &'static [culprit_model::resources::SignalRule] {
        portable::SIGNAL_RULES
    }

    fn plan_rule_labels(&self) -> &'static [culprit_check_kit::plan_rule_labels::RuleLabel] {
        portable::plan::PLAN_RULE_LABELS
    }

    fn preserved_plan_table_kinds(&self) -> &'static [&'static str] {
        portable::PRESERVED_TABLE_KINDS
    }

    fn evidence_policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_check_kit::evidence::requirements::EvidencePolicy {
            settings_sources: &[culprit_postgres_knowledge::scan_sources::ADVICE_SETTINGS.name],
            per_node_index_usage_source: None,
        }
    }

    fn configuration_applicability_problem(&self, snapshot: &crate::SnapshotDraft) -> Option<String> {
        culprit_postgres_knowledge::settings::cohort::settings_problem(&snapshot.postgres_configuration()?)
    }

    fn replication_channel(&self) -> Option<&'static culprit_check_kit::replication::ChannelTrend> {
        Some(&culprit_postgres_knowledge::replication::CHANNEL_TREND)
    }

    fn cleanup_check_evidence(
        &self,
        source: crate::ResolvedSnapshot<'_>,
    ) -> crate::Result<Vec<culprit_check_kit::maintenance::RetainedCleanup>> {
        let snapshot = source.wire();
        let Some(retention) = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.retention.as_ref()) else {
            return Ok(Vec::new());
        };
        culprit_model::OwnerVisitor::walk(retention, &mut |id| id == &source.engine().id())
            .map_err(|_| crate::EngineRefusal::InvalidSource)?;
        Ok(culprit_postgres_knowledge::retention::diagnosis_holders(retention))
    }

    fn replica_lag_advice(&self) -> culprit_checks::replica_lag::NativeAdvice {
        culprit_checks::replica_lag::NativeAdvice {
            inspect_slot: Some(portable::advice_fragments::family::slot_inspection_sql),
            ..Default::default()
        }
    }

    fn large_value_advice(&self) -> Option<&'static culprit_check_kit::table_advice::NativeTableAdvice> {
        Some(&culprit_postgres_knowledge::json_columns::ADVICE)
    }

    fn prepared_owner_checks<'a>(
        &self,
        source: crate::ResolvedSnapshot<'a>,
        base: &'a crate::SnapshotBase,
    ) -> crate::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        use crate::analysis::checks::postgres::{
            dead_rows, hot_updates, jit_overhead, multixact_age, parallel_worker_shortfall, table_bloat, xid_age,
        };
        Ok(vec![
            Box::new(xid_age::bind(source, base)),
            Box::new(jit_overhead::bind(source, base)),
            Box::new(hot_updates::bind(source, base)),
            Box::new(table_bloat::bind(source, base)),
            Box::new(multixact_age::bind(source, base)),
            Box::new(dead_rows::bind(source, base)),
            Box::new(parallel_worker_shortfall::bind(source, base)),
        ])
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(catalogs::PgFamilyCatalog::postgres())
    }

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        Some(&culprit_postgres_knowledge::timescale::jobs::JOBS_SECTION)
    }

    fn configuration_check<'s>(
        &self,
        snapshot: &'s crate::SnapshotDraft,
        access: crate::EngineAccess,
        _plans: crate::CheckPlans<'_>,
    ) -> crate::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        Ok(Some(Box::new(crate::analysis::checks::postgres::config::PostgresConfigDiagnosis::from_snapshot(
            snapshot, access,
        )?)))
    }

    fn stale_statistics(&self, snapshot: &crate::SnapshotDraft) -> Vec<culprit_check_kit::statistics::StaleStatistics> {
        snapshot
            .tables
            .iter()
            .filter_map(|table| {
                let rows = table.rows?;
                use culprit_postgres_knowledge::dead_rows::{AutovacuumTask, autovacuum_trigger};
                let disabled = table.storage.as_ref().is_some_and(|storage| storage.autovacuum_off())
                    || snapshot
                        .setting("autovacuum")
                        .is_some_and(|setting| !matches!(setting.value.trim(), "on" | "true" | "1"));
                let trigger = autovacuum_trigger(AutovacuumTask::Analyze, rows, disabled, |name| {
                    table
                        .storage
                        .as_ref()
                        .and_then(|storage| storage.option(name))
                        .or_else(|| snapshot.setting(name).and_then(|setting| setting.value.trim().parse().ok()))
                });
                culprit_postgres_knowledge::stale_statistics::assess(
                    &table.schema,
                    &table.name,
                    rows,
                    table.modifications_since_analyze?,
                    table.last_analyze.as_deref(),
                    trigger,
                )
            })
            .collect()
    }

    fn recognizes_public_setting(&self, scope: &str, name: &str) -> bool {
        match scope {
            "server" if name == crate::REPLICA_SETTING => true,
            "server" | "session" => {
                name != "application_name"
                    && culprit_postgres_knowledge::settings::SELECTED.names().any(|key| key == name)
            }
            "database" => name == "datfrozenxid_age",
            "status" => name == "pg_stat_statements.dealloc",
            _ => false,
        }
    }

    fn record_profile(&self) -> Option<&'static super::Profile> {
        Some(&culprit_postgres_portable::PROFILE)
    }

    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::telemetry::{
            TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE,
        };
        use crate::{SnapshotOptIn::*, source_id};

        match opt_in {
            SharedResources => &[source_id::SHARED_MEMORY_ALLOCATIONS],
            RequestMemory => &[source_id::CURRENT_REQUEST_MEMORY],
            SessionMemory => &[],
            PageWaitTargets => &[],
            TaskSpace => &[],
            MemoryFailures => &[],
            NativeFailures => {
                &[TIMESCALE_JOBS_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE]
            }
        }
    }

    fn snapshot_opt_in_has_evidence(&self, opt_in: crate::SnapshotOptIn, snapshot: &crate::SnapshotDraft) -> bool {
        use crate::{SnapshotOptIn::*, facts::postgres};
        match opt_in {
            NativeFailures => {
                postgres::log_failures(snapshot).is_some() || postgres::timescale_jobs(snapshot).is_some()
            }
            RequestMemory | SessionMemory | PageWaitTargets | TaskSpace | MemoryFailures | SharedResources => false,
        }
    }

    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        Some(EDITOR_CATALOG)
    }

    fn commit_counter_kind(
        &self,
        source: &str,
        set: &crate::telemetry::NativeCounterSet,
        counter: &crate::telemetry::NativeCounterSample,
    ) -> Option<crate::CommitPipelineCounterKind> {
        commit_pipeline::counter_kind(source, set, counter)
    }

    fn commit_wait_stage(&self, native_type: &str) -> Option<crate::CommitPipelineStage> {
        commit_pipeline::wait_stage(native_type).or_else(|| match self.native_wait_mechanism(native_type) {
            Some(crate::telemetry::WaitMechanism::LogRateGovernance(component)) => {
                Some(crate::CommitPipelineStage::RateGovernance { component: Some(component) })
            }
            _ => None,
        })
    }

    fn wait_display_labels(&self) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
        &[
            culprit_model::catalog_key!("provider.postgres.wait.data_files"),
            culprit_model::catalog_key!("provider.postgres.wait.running"),
        ]
    }

    fn client_result_output_wait_type(&self) -> Option<&'static str> {
        Some("Client: ClientWrite")
    }

    fn native_wait_class(&self, native_type: &str) -> Option<crate::telemetry::WaitClass> {
        culprit_postgres_knowledge::family::activity::wait_class(self.native_wait_mechanism(native_type), native_type)
    }

    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Good,
            empty_message: key!("view.dashboard.replication.none_postgres"),
        }
    }

    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::SampledSessions
    }

    fn normalize_native_settings_version(
        &self,
        format: crate::telemetry::NativeSettingsFormat,
        raw_version: &str,
    ) -> Option<String> {
        if format != crate::telemetry::NativeSettingsFormat::PostgresSettings {
            return None;
        }
        culprit_postgres_knowledge::settings::normalize_version(raw_version)
    }

    fn connection_outcome_profile(
        &self,
        source: &str,
        counters: &crate::telemetry::NativeCounterSet,
    ) -> Option<crate::ConnectionOutcomeProfile> {
        culprit_postgres_knowledge::connection_outcomes::profile(source, counters)
    }

    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        if !change.index.is_disabled {
            return change.separate_index(|| t!("common.widen_index.postgres", index = &change.index.name));
        }
        use portable::advice_fragments as sql;
        let index = &change.index.name;
        let (action, summary) = if crate::version_at_least(&change.server().version, [12, 0, 0]) {
            (sql::REINDEX_CONCURRENTLY, t!("common.bring_back.postgres", index = index))
        } else {
            (sql::REINDEX, t!("common.bring_back.postgres_not_concurrently", index = index))
        };
        let mut builder = culprit_model::AdviceSql::builder();
        builder
            .fragment(action)
            .qualified_object(
                &[&change.index.schema, index],
                &sql::ADVICE_SYNTAX,
                culprit_model::AdviceIdentifierQuote::Engine,
            )
            .fragment(sql::family::SEMICOLON);
        change.restore(Some(builder.build().into()), summary)
    }

    fn wait_report_notes(
        &self,
        snapshot: &crate::SnapshotDraft,
        _scope: crate::WaitScope,
        io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        let computed = io_timing_change.is_none().then(|| {
            let timing_off = match snapshot.setting("track_io_timing") {
                Some(s) => !matches!(s.value.trim().to_ascii_lowercase().as_str(), "on" | "true" | "1"),
                None => !snapshot.waits.iter().any(|w| {
                    crate::waits::WaitClass::classify(&w.category) == crate::waits::WaitClass::Io
                        && w.measured_wait_ms().is_some()
                }),
            };
            timing_off.then(|| {
                crate::analysis::support::setting_change_in(
                    &snapshot.server,
                    "track_io_timing",
                    &portable::PROFILE.setting_on(),
                    &portable::PROFILE,
                )
            })
        });
        let computed = computed.flatten();
        let change = io_timing_change.or(computed.as_ref());
        let mut notes = vec![t!("view.waits.note.postgres", now = t!("core.dashboard.tile.now"))];
        if let Some(change) = change {
            let profile = &portable::PROFILE;
            let sql = change.sql.as_ref().and_then(|sql| {
                culprit_model::present_advice(
                    sql,
                    culprit_model::AdviceDisclosure::Redacted,
                    profile.dialect(),
                    profile.grammar(),
                )
                .ok()
            });
            notes.push(match sql {
                Some(sql) => t!("view.waits.note.track_io_timing_sql", how = &change.how, sql = sql.replace('\n', " ")),
                None => t!("view.waits.note.track_io_timing", how = &change.how),
            });
        }
        notes
    }
}

mod commit_pipeline;
