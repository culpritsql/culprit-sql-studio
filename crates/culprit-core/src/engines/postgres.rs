//! PostgreSQL, including the managed services (RDS, Aurora, Azure, Cloud SQL).

use super::{
    ExistingIndexAdvice, ExistingIndexChange, MissingWaitEvidence, NativeEngineSpec, OperationalDashboard, key, t,
};
use crate::retained_synthesis::collected_evidence::catalogs;
use culprit_model::SettingChange;

use culprit_postgres_portable as portable;
pub(super) use portable::PRIMARY_PRODUCT;

pub(super) struct Postgres;

const ARCHIVE_PLACEHOLDERS: &[&str] = crate::source_id::archive_sources![
    culprit_model::coverage::sources::TABLES,
    culprit_model::coverage::sources::INDEXES,
    culprit_model::coverage::sources::COLUMNS,
    culprit_model::coverage::sources::FOREIGN_KEYS,
    culprit_model::coverage::sources::TABLE_STORAGE,
    crate::source_id::CONSTRAINTS,
    crate::source_id::TIMESCALE_HYPERTABLES,
    crate::source_id::TIMESCALE_CHUNKS,
    crate::source_id::TIMESCALE_INDEXES,
    culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_JOBS_SOURCE,
    culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_JOB_RUNS_SOURCE,
    culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
    culprit_model::coverage::sources::WORKLOAD,
    culprit_model::coverage::sources::QUERY_COSTS,
    culprit_model::coverage::sources::SETTINGS,
    crate::source_id::ADVICE_SETTINGS,
    crate::source_id::SHARED_MEMORY_ALLOCATIONS,
    culprit_protocol::READABLE_SECONDARY_RECOVERY_SOURCE,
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

pub(crate) static ANALYSIS_POLICY: culprit_check_kit::engine_policy::EngineAnalysisPolicy =
    culprit_check_kit::engine_policy::EngineAnalysisPolicy {
        id: &portable::ID,
        plan: &PLAN_ANALYSIS_POLICY,
        brief_rules: &portable::BRIEF_RULES,
        non_config_settings: &["datfrozenxid_age", culprit_postgres_knowledge::statements::EVICTIONS_SETTING],
        short_plan_rule_labels: culprit_postgres_knowledge::family::plan_labels::SHORT_PLAN_RULE_LABELS,
        connection_detail_signals: &[
            culprit_model::resources::signal_id::SESSION_LENGTH,
            culprit_model::resources::signal_id::SESSIONS_ABANDONED,
        ],
    };

impl NativeEngineSpec for Postgres {
    fn statement_evictions_setting(&self) -> Option<&'static str> {
        Some(culprit_postgres_knowledge::statements::EVICTIONS_SETTING)
    }

    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_postgres_knowledge::sql_lint::CONTRIBUTION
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

    fn replica_statuses(&self, role: culprit_model::resources::ReplicaRole) -> super::ReplicaStatuses {
        match role {
            culprit_model::resources::ReplicaRole::Slot => super::ReplicaStatuses {
                states: &[],
                sync_modes: &["logical", "physical"],
                wal_states: &["reserved", "extended", "unreserved", "lost"],
            },
            culprit_model::resources::ReplicaRole::Replica | culprit_model::resources::ReplicaRole::ThisServer => {
                super::ReplicaStatuses {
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
                }
            }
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
    ) -> culprit_model::error::Result<Vec<culprit_check_kit::maintenance::RetainedCleanup>> {
        let snapshot = source.wire();
        let Some(retention) = snapshot.pressure.as_ref().and_then(|pressure| pressure.native.retention.as_ref()) else {
            return Ok(Vec::new());
        };
        culprit_model::OwnerVisitor::walk(retention, &mut |id| id == &source.engine().id())
            .map_err(|_| culprit_model::EngineRefusal::InvalidSource)?;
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
        catalog: culprit_checks::indexes::AdmittedCatalog<'a>,
    ) -> culprit_model::error::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        use crate::analysis::checks::postgres::{
            dead_rows, jit_overhead, multixact_age, parallel_worker_shortfall, table_bloat, xid_age,
        };
        let base = catalog.base();
        Ok(vec![
            Box::new(xid_age::bind(source, base)),
            Box::new(jit_overhead::bind(source, base)),
            Box::new(culprit_postgres_knowledge::hot_updates::HotUpdatesDiagnosis::default()),
            Box::new(table_bloat::bind(source, base)),
            Box::new(multixact_age::bind(source, base)),
            Box::new(dead_rows::bind(source, base)),
            Box::new(parallel_worker_shortfall::bind(source, base)),
        ])
    }

    fn retained_catalog(&self) -> Box<dyn catalogs::CatalogProjection> {
        Box::new(culprit_postgres_knowledge::catalog_scan::archive::Archive::default())
    }

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        Some(&culprit_postgres_knowledge::timescale::jobs::JOBS_SECTION)
    }

    fn configuration_check<'s>(
        &self,
        snapshot: &'s crate::SnapshotDraft,
        access: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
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
                let options = table.storage.as_ref().map(|storage| storage.parsed_options()).unwrap_or_default();
                let trigger = culprit_postgres_knowledge::autovacuum::Autovacuum::new(options, &snapshot.settings)
                    .analyze_trigger(rows);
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
            "status" => name == culprit_postgres_knowledge::statements::EVICTIONS_SETTING,
            _ => false,
        }
    }

    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        Some(&culprit_postgres_portable::PROFILE)
    }

    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        ARCHIVE_PLACEHOLDERS
    }
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        use crate::{SnapshotOptIn::*, source_id};
        use culprit_postgres_knowledge::timescale::jobs::evidence::{
            TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE, TIMESCALE_JOB_RUNS_SOURCE, TIMESCALE_JOBS_SOURCE,
        };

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

    fn editor_catalog_queries(&self) -> Option<culprit_protocol::editor::EditorCatalogQueries> {
        Some(culprit_postgres_knowledge::family::catalog::EDITOR_CATALOG)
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

    fn wait_display_labels(&self) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
        &[
            culprit_model::catalog_key!("provider.postgres.wait.data_files"),
            culprit_model::catalog_key!("provider.postgres.wait.running"),
        ]
    }

    fn client_result_output_wait_type(&self) -> Option<&'static str> {
        Some("Client: ClientWrite")
    }

    fn native_wait_class(&self, native_type: &str) -> Option<culprit_model::waits::WaitClass> {
        culprit_postgres_knowledge::family::activity::wait_class(self.native_wait_mechanism(native_type), native_type)
    }

    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: culprit_model::reports::dashboard::TileStatus::Good,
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
        counters: &culprit_model::native_counters::NativeCounterSet,
    ) -> Option<culprit_model::resources::ConnectionOutcomeProfile> {
        culprit_postgres_knowledge::connection_outcomes::profile(source, counters)
    }

    fn table_ddl_source(&self, table: &crate::TableStat) -> culprit_model::catalog::TableDdlSource {
        culprit_postgres_knowledge::timescale::table_ddl_source(table.kind.as_deref())
    }

    fn permits_drift_index(&self, target: Option<&crate::TableStat>, source: &crate::IndexStat) -> bool {
        culprit_postgres_knowledge::timescale::permits_drift_index(
            target.and_then(|table| table.kind.as_deref()),
            target.and_then(|table| table.storage.as_ref()?.hypertable.as_ref()),
            source.is_unique,
            &source.key_names(),
        )
    }

    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        if !change.index.is_disabled {
            return change.separate_index(|| t!("common.widen_index.postgres", index = &change.index.name));
        }
        use portable::advice_fragments as sql;
        let index = &change.index.name;
        let (action, summary) = if culprit_model::version_at_least(&change.server().version, [12, 0, 0]) {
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
        _scope: culprit_model::waits::WaitScope,
        io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        let computed = io_timing_change.is_none().then(|| {
            let timing_off = match snapshot.setting("track_io_timing") {
                Some(s) => !matches!(s.value.trim().to_ascii_lowercase().as_str(), "on" | "true" | "1"),
                None => !snapshot.waits.iter().any(|w| {
                    culprit_model::waits::WaitClass::classify(&w.category) == culprit_model::waits::WaitClass::Io
                        && w.measured_wait_ms().is_some()
                }),
            };
            timing_off.then(|| {
                culprit_check_kit::settings::setting_change(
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
