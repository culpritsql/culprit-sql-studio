//! PostgreSQL, including the managed services (RDS, Aurora, Azure, Cloud SQL).

use super::{ExistingIndexAdvice, ExistingIndexChange, NativeEngineSpec, OperationalDashboard, key, t};
use crate::retained_synthesis::collected_evidence::catalogs;

use culprit_postgres_portable as portable;
pub(super) use portable::PRIMARY_PRODUCT;

pub(super) struct Postgres;

static PLAN_ANALYSIS_POLICY: culprit_check_kit::engine_policy::PlanAnalysisPolicy =
    culprit_check_kit::engine_policy::PlanAnalysisPolicy {
        insight_rules: culprit_postgres_knowledge::plan_labels::PLAN_RULES,
        hypertable_chunk_table_kind: Some(portable::CHUNK_TABLE_KIND),
        preserved_table_kinds: portable::PRESERVED_TABLE_KINDS,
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
            "server" if name == culprit_model::catalog::REPLICA_SETTING => true,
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

    fn scan_sources(&self) -> &'static culprit_protocol::scan_sources::ScanSources<&'static [&'static str]> {
        crate::source_id::bind_scan_sources!(culprit_postgres_knowledge::scan_sources::SCAN_SOURCES)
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

    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: culprit_model::reports::dashboard::TileStatus::Good,
            empty_message: key!("view.dashboard.replication.none_postgres"),
        }
    }

    fn wait_signals(&self, point: &crate::telemetry::ActivityObservation) -> crate::telemetry::NativeWaitSignals {
        use crate::telemetry::{DiagnosticSignal, NativeWaitSignals, PostgresDiagnosticSignal as Signal};
        NativeWaitSignals { request: Signal::request(point).map(DiagnosticSignal::Postgres), resources: Vec::new() }
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        &culprit_postgres_knowledge::wait_policy::RULES
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        &culprit_postgres_knowledge::wait_policy::WAITS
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
}
