use super::{ExistingIndexAdvice, ExistingIndexChange, MissingWaitEvidence, OperationalDashboard};
use culprit_model::Engine;
use culprit_model::SettingChange;
use culprit_model::reports::dashboard::{Tile, TileStatus};
use culprit_protocol::editor::EditorCatalogQueries;

/// Only native statuses explicitly declared for a replica role can be shared.
#[derive(Clone, Copy, Default)]
pub struct ReplicaStatuses {
    pub states: &'static [&'static str],
    pub sync_modes: &'static [&'static str],
    pub wal_states: &'static [&'static str],
}

/// Source-owned evidence, catalogs, and native admission for one engine.
pub trait NativeEngineSpec: Send + Sync {
    /// Engine-declared DDL lint syntax facts, type aliases, and single-engine rules.
    fn sql_lint_contribution(&self) -> &'static culprit_check_kit::sql_lint::SqlLintContribution {
        &culprit_check_kit::sql_lint::SqlLintContribution::EMPTY
    }

    /// Only an engine with a matching read needs earlier unpartitioned observations.
    fn apply_native_baselines(
        &self,
        _current: &mut crate::SnapshotDraft,
        _previous: &mut dyn Iterator<Item = std::borrow::Cow<'_, crate::SnapshotDraft>>,
    ) {
    }

    /// Running-total sources that record evictions name their counter alongside the native read.
    fn statement_evictions_setting(&self) -> Option<&'static str> {
        None
    }

    fn replica_statuses(&self, _role: culprit_model::resources::ReplicaRole) -> ReplicaStatuses {
        ReplicaStatuses::default()
    }

    /// Native read identifiers outside the portable coverage catalog.
    fn declares_native_source(&self, _source: &str) -> bool {
        false
    }

    /// Only these fixed catalog reasons may be kept for this native source in a public snapshot.
    fn public_evidence_issues(&self, _source: &str) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
        &[]
    }

    /// Only the registered counter schema establishes which key and native name may be shown together.
    fn declares_replication_counter(&self, _key: &str, _native_name: &str) -> bool {
        false
    }

    fn transaction_states(&self) -> &'static [&'static str] {
        &[]
    }

    /// Engine-declared pressure signal normalization rules.
    fn signal_rules(&self) -> &'static [culprit_model::resources::SignalRule] {
        &[]
    }

    /// Engine-declared message key (`since`, `key`) explaining why an unread index backing a foreign
    /// key cannot be dropped when the storage engine requires a backing index.
    fn required_foreign_key_index_note(&self) -> Option<culprit_model::i18n::CatalogKey<'static>> {
        None
    }

    /// Engine-declared display labels for engine-specific plan rules.
    fn plan_rule_labels(&self) -> &'static [culprit_check_kit::plan_rule_labels::RuleLabel] {
        &[]
    }

    /// Node table kinds preserved across plan catalog enrichment when no catalog override applies.
    fn preserved_plan_table_kinds(&self) -> &'static [&'static str] {
        &[]
    }

    /// Synthetic computed-expression output column prefixes omitted from lookup include suggestions.
    fn synthetic_plan_column_prefixes(&self) -> &'static [&'static str] {
        &[]
    }

    /// Engine-declared source IDs used by portable evidence rules.
    fn evidence_policy(&self) -> culprit_check_kit::evidence::requirements::EvidencePolicy {
        culprit_check_kit::evidence::requirements::EvidencePolicy::default()
    }

    /// Whether this owner verifies sharding metadata for index catalog completeness.
    fn verifies_index_catalog_sharding(&self) -> bool {
        false
    }

    /// Engine-specific prerequisite for index catalog completeness on tables matching `judged`.
    fn index_catalog_problem(
        &self,
        _snapshot: &crate::SnapshotDraft,
        _judged: &dyn Fn(&str, &str) -> bool,
    ) -> Option<String> {
        None
    }

    /// Bind one finding to its original measurement. Engines whose checks
    /// combine several fields declare those inputs with the check.
    fn supplies_setting_evidence(&self, setting: &crate::telemetry::SettingObservation, subject: &str) -> bool {
        use culprit_model::MeasurementScope;
        setting.name == subject
            && matches!(setting.scope, MeasurementScope::Server | MeasurementScope::Node | MeasurementScope::Database)
    }

    /// Only settings in a native, public measurement population may be shared.
    /// An owner without a settings source admits no user-supplied setting names.
    fn recognizes_public_setting(&self, _scope: &str, _name: &str) -> bool {
        false
    }

    /// Engine-specific configuration applicability prerequisite.
    fn configuration_applicability_problem(&self, _snapshot: &crate::SnapshotDraft) -> Option<String> {
        None
    }

    fn replication_channel(&self) -> Option<&'static culprit_check_kit::replication::ChannelTrend> {
        None
    }

    fn cleanup_check_evidence(
        &self,
        _: crate::ResolvedSnapshot<'_>,
    ) -> culprit_model::error::Result<Vec<culprit_check_kit::maintenance::RetainedCleanup>> {
        Ok(Vec::new())
    }

    fn cleanup_check_words(&self) -> Option<culprit_check_kit::maintenance::CleanupWords> {
        None
    }

    /// Optional native actions for the replication populations this owner can report.
    fn replica_lag_advice(&self) -> culprit_checks::replica_lag::NativeAdvice {
        Default::default()
    }

    /// Plain snapshots require an explicit native converter. An acquisition's
    /// settings format or a declared read takes precedence when present.
    fn plain_setting_projection(&self) -> Option<super::PlainSettingProjection> {
        None
    }

    /// Create the native projector for one authenticated set of retained catalogs.
    fn retained_catalog(&self) -> Box<dyn crate::retained_synthesis::collected_evidence::catalogs::CatalogProjection> {
        Box::new(crate::retained_synthesis::collected_evidence::catalogs::SettingsOnly)
    }

    /// Portable policy for canonical reconstruction of original native records.
    #[doc(hidden)]
    fn record_profile(&self) -> Option<&'static culprit_model::Profile> {
        None
    }

    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        None
    }

    fn jobs_declaration(&self) -> Option<&'static culprit_check_kit::sections::JobsDecl> {
        None
    }

    /// Settings and tuning evidence that this owner can contribute to Kit.
    fn check_contributions(
        &self,
        _source: crate::ResolvedSnapshot<'_>,
        _origin: culprit_model::SectionProvenance,
    ) -> culprit_model::error::Result<Option<culprit_check_kit::Contributions>> {
        Ok(None)
    }

    /// Configuration decisions and wording from the admitted native owner.
    fn configuration_check<'s>(
        &self,
        _snapshot: &'s crate::SnapshotDraft,
        _access: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        Ok(None)
    }

    fn read_committed_snapshot_off(&self, _snapshot: &crate::SnapshotDraft) -> bool {
        false
    }

    /// Only owners with a native optimizer request source contribute these candidates.
    fn optimizer_candidates(
        &self,
        _snapshot: &crate::SnapshotDraft,
        _engine: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
        _findings: &std::collections::HashSet<&culprit_model::FindingId>,
    ) -> Vec<culprit_model::reports::advice::IndexCandidate> {
        Vec::new()
    }

    fn permits_table_index_advice(&self, _snapshot: &crate::SnapshotDraft, _schema: &str, _table: &str) -> bool {
        true
    }

    /// Statistics age rules supplied by the native owner for a selected catalog.
    fn stale_statistics(
        &self,
        _snapshot: &crate::SnapshotDraft,
    ) -> Vec<culprit_check_kit::statistics::StaleStatistics> {
        Vec::new()
    }

    fn automatic_statistics_updates(&self, _snapshot: &crate::SnapshotDraft) -> bool {
        false
    }

    /// Native worker queue and source-qualified accumulated waits.
    fn worker_queue(
        &self,
        _snapshot: &crate::SnapshotDraft,
        _access: culprit_model::engine_access::EngineAccess,
    ) -> Option<culprit_check_kit::worker_queue::WorkerQueue> {
        None
    }

    /// Ordered archive coverage placeholders contributed by this native owner.
    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        &[]
    }

    /// Optional native source accounting for plans recovered from retained workloads.
    /// Other owners can still supply parsed plans without claiming this source was read.
    fn archive_retained_plan_source(&self) -> Option<culprit_model::Source> {
        None
    }

    /// Source IDs the built-in collector reports in response to this request.
    /// An empty slice means the collector leaves accounting to the scan backstop.
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str];

    /// Whether the engine's typed snapshot evidence accounts for this request without a top-level source outcome.
    fn snapshot_opt_in_has_evidence(&self, _opt_in: crate::SnapshotOptIn, _snapshot: &crate::SnapshotDraft) -> bool {
        false
    }

    fn missing_wait_evidence(&self) -> MissingWaitEvidence;

    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: TileStatus::Unavailable,
            empty_message: culprit_model::key!("view.dashboard.replication.unreadable"),
        }
    }

    /// The admitted engine decides whether its workload capture is at risk of running out of space.
    fn statistics_storage_warning(
        &self,
        _settings: &[culprit_model::catalog::Setting],
    ) -> Option<culprit_model::i18n::Message> {
        None
    }

    fn native_operational_tiles(
        &self,
        _report: &crate::Report,
        _profile: &culprit_model::Profile,
    ) -> Option<(Tile, Tile)> {
        None
    }

    fn bind_scan_checks<'a>(
        &self,
        _snapshot: &'a crate::SnapshotDraft,
    ) -> culprit_model::error::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        Ok(Vec::new())
    }

    /// Optimizer diagnoses supplied by the owner of the prepared scan.
    /// Owner diagnoses whose witnesses borrow from the prepared scan and its admitted base.
    fn key_lookup_rule(&self) -> Option<culprit_model::plan::PlanRuleId> {
        None
    }

    fn check_plan_warnings(
        &self,
        _plan: culprit_plans::insights::PlanInput<'_>,
        _query: &crate::QueryStat,
        _insights: &[culprit_model::plan::PlanInsight],
        _statistics: &[culprit_model::catalog::StatisticsInfo],
        _tables: &[culprit_model::catalog::TableStat],
    ) -> culprit_check_kit::plan_warnings::NativeWarnings {
        Default::default()
    }

    fn local_wait_words(&self) -> Option<fn() -> String> {
        None
    }

    fn large_value_advice(&self) -> Option<&'static culprit_check_kit::table_advice::NativeTableAdvice> {
        None
    }

    fn prepared_owner_checks<'a>(
        &self,
        _source: crate::ResolvedSnapshot<'a>,
        _catalog: culprit_checks::indexes::AdmittedCatalog<'a>,
    ) -> culprit_model::error::Result<Vec<Box<dyn culprit_check_kit::Check + 'a>>> {
        Ok(Vec::new())
    }

    fn terminal_history_wording(&self) -> Option<culprit_model::workload::TerminalHistoryWording> {
        None
    }

    /// Only the native source owner defines connection-counter populations and optional same-read clocks.
    fn connection_outcome_profile(
        &self,
        _source: &str,
        _counters: &culprit_model::native_counters::NativeCounterSet,
    ) -> Option<culprit_model::resources::ConnectionOutcomeProfile> {
        None
    }

    /// Source-owned native statement qualifiers may identify a compute member. A scope label, endpoint or query
    /// identifier alone cannot supply that identity; the enclosing read must independently qualify its epoch.
    fn statement_counter_member(
        &self,
        _identity: &culprit_model::identity::NativeQueryIdentity,
    ) -> Option<culprit_model::identity::SharedResourceIdentity> {
        None
    }

    /// Additional native retry counts from a qualified statement row. Engines without this evidence leave it absent.
    fn statement_retries(
        &self,
        _source: &str,
        _sample: &culprit_protocol::StatementCounterSample,
    ) -> Option<culprit_yugabyte_portable::reports::StatementRetryCounts> {
        None
    }

    /// Retry accounting for a recorded query population with a native identity.
    fn query_retries(
        &self,
        _query: &crate::QueryStat,
    ) -> Option<(
        culprit_model::identity::SharedResourceIdentity,
        culprit_yugabyte_portable::reports::StatementRetryCounts,
    )> {
        None
    }

    /// Native wait that observes a stalled result transfer. Only a source that declares it can produce that signal.
    fn client_result_output_wait_type(&self) -> Option<&'static str> {
        None
    }

    /// Exact, argument-free catalog phrases this owner emits in saved wait rows.
    /// Recognition permits display only. It never establishes a wait mechanism.
    fn wait_display_labels(&self) -> &'static [culprit_model::i18n::CatalogKey<'static>] {
        &[]
    }

    /// Optional explanation and next step for one qualified, direct blocking edge.
    fn focused_lock_guidance(
        &self,
        _head: &culprit_model::ActivityKey,
        _wait_type: &str,
        _lock: &crate::blocking::LockWait,
    ) -> Option<(culprit_model::i18n::Message, culprit_model::i18n::Message)> {
        None
    }

    /// Meaning of an individual source-native wait type, independently of translated category labels.
    fn native_wait_mechanism(&self, native_type: &str) -> Option<culprit_model::waits::WaitMechanism> {
        (self.client_result_output_wait_type() == Some(native_type))
            .then_some(culprit_model::waits::WaitMechanism::ClientResultOutput)
    }

    /// Broad wait class for an individual source-native wait type when its mechanism does not already imply one.
    fn native_wait_class(&self, _native_type: &str) -> Option<culprit_model::waits::WaitClass> {
        None
    }

    /// Exact native commit-stage meaning, separate from historical wait-counter classification.
    fn commit_wait_stage(&self, native_type: &str) -> Option<crate::CommitPipelineStage> {
        match self.native_wait_mechanism(native_type) {
            Some(culprit_model::waits::WaitMechanism::LogRateGovernance(component)) => {
                Some(crate::CommitPipelineStage::RateGovernance { component: Some(component) })
            }
            _ => None,
        }
    }

    /// Native log-counter meaning. Source/type/unit/reset/scope are preserved by the pure consumer.
    fn commit_counter_kind(
        &self,
        _source: &str,
        _set: &culprit_model::native_counters::NativeCounterSet,
        _counter: &culprit_model::native_counters::NativeCounterSample,
    ) -> Option<crate::CommitPipelineCounterKind> {
        None
    }

    /// Whether un-incarnated database captures require an explicit local member/owner witness before pairing catalogs.
    fn requires_local_catalog_owner_without_incarnation(&self) -> bool {
        false
    }

    /// Whether target-level schema catalogs (`Tables`, `Indexes`, `Columns`, etc., excluding node-local `Settings`)
    /// apply across node-partitioned captures within the same cluster incarnation.
    fn shares_cluster_catalog_across_nodes(&self) -> bool {
        false
    }

    /// Normalizes and validates a raw version string for a native telemetry Settings format owned by this engine.
    /// Fails closed (`None`) on unsupported or unrecognized major versions.
    fn normalize_native_settings_version(
        &self,
        _format: crate::telemetry::NativeSettingsFormat,
        _raw_version: &str,
    ) -> Option<String> {
        None
    }

    /// A safe edit of the recorded definition, or the reason a separate index is needed.
    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice;

    /// Engine-specific explanatory notes for the Waits report.
    fn wait_report_notes(
        &self,
        _snapshot: &crate::SnapshotDraft,
        _scope: culprit_model::waits::WaitScope,
        _io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        Vec::new()
    }

    /// Attach prior-scan baselines to engine-specific operational observations when comparing two snapshots.
    fn compare_engine_observations(&self, _previous: &crate::SnapshotDraft, _current: &mut crate::SnapshotDraft) {}

    /// Baseline reading recorded on an engine-specific operational observation, if any.
    fn snapshot_baseline_reference<'a>(
        &self,
        _snapshot: &'a crate::SnapshotDraft,
    ) -> Option<&'a culprit_model::measurement::CounterReading> {
        None
    }

    /// Choose the source for this table's definition using the selected owner's catalog.
    fn table_ddl_source(&self, _table: &crate::TableStat) -> culprit_model::catalog::TableDdlSource {
        culprit_model::catalog::TableDdlSource::catalog()
    }

    /// The target catalog must support the source index's definition before drift can offer SQL.
    fn permits_drift_index(&self, _target: Option<&crate::TableStat>, _source: &crate::IndexStat) -> bool {
        true
    }

    /// Primary-key column list rendered inside `CONSTRAINT ... PRIMARY KEY (...)` in synthesized `CREATE TABLE` DDL.
    fn table_ddl_primary_key_columns(
        &self,
        pk: &crate::IndexStat,
        syntax: &culprit_model::AdviceSyntax,
        out: &mut culprit_model::AdviceSqlBuilder,
    ) -> Result<(), culprit_model::i18n::Message> {
        for (i, col) in pk.columns.iter().enumerate() {
            if i > 0 {
                out.fragment(syntax.comma_space);
            }
            out.schema_object(crate::dialect::strip_asc_desc(col).0, culprit_model::AdviceIdentifierQuote::Strict);
        }
        Ok(())
    }

    /// Trailing storage/distribution clause appended before `;` on synthesized `CREATE TABLE` DDL (`YugabyteDB`).
    fn table_ddl_table_suffix(&self, _table: &crate::TableStat, _out: &mut culprit_model::AdviceSqlBuilder) {}

    /// Optional explanatory comment emitted ahead of `CREATE TABLE` in `TableDdl` (`YugabyteDB`).
    fn table_ddl_leading_note(&self, _table: &crate::TableStat) -> Option<culprit_model::i18n::Message> {
        None
    }

    /// Whether `table_ddl` skips secondary indexes that have no captured `CREATE INDEX` definition (`SQLite`).
    fn table_ddl_skips_undefined_secondary_indexes(&self) -> bool {
        false
    }

    /// Retained interval-history store policy and wording keys for portable workload checks and summaries.
    fn interval_history_policy(&self) -> culprit_check_kit::recorded_waits::IntervalHistoryPolicy {
        culprit_check_kit::recorded_waits::IntervalHistoryPolicy::NONE
    }
}

pub(crate) fn retained_settings_product_id(format: crate::telemetry::NativeSettingsFormat) -> &'static str {
    use crate::telemetry::NativeSettingsFormat;

    match format {
        NativeSettingsFormat::PostgresSettings => super::postgres::PRIMARY_PRODUCT.id,
        NativeSettingsFormat::MysqlGlobalVariables => {
            culprit_mysql_knowledge::settings::product_id(culprit_mysql_knowledge::reads::Flavor::Mysql)
        }
        NativeSettingsFormat::MariaDbGlobalVariables => {
            culprit_mysql_knowledge::settings::product_id(culprit_mysql_knowledge::reads::Flavor::Mariadb)
        }
        NativeSettingsFormat::MssqlSettings | NativeSettingsFormat::AzureSqlManagedInstanceSettings => {
            super::mssql::PRIMARY_PRODUCT.id
        }
    }
}

/// The label of a recorded capability. Branded capabilities identify their own contribution.
pub fn recorded_capability_label(capability: culprit_model::Capability) -> String {
    use culprit_model::Capability;
    let profile = match capability {
        Capability::IntervalHistory | Capability::EstimatedPlans => Some(&culprit_mssql_portable::PROFILE),
        Capability::StatementStats => Some(&culprit_postgres_portable::PROFILE),
        Capability::PerformanceSchema => Some(&culprit_mysql_portable::PROFILE),
        _ => None,
    };
    capability.label_for_profile(profile)
}

pub fn native_spec(engine: Engine) -> &'static dyn NativeEngineSpec {
    let id = engine.id();
    native_spec_for_id(&id)
}

/// Dispatch source-native facts for a typed wire owner without reading its portable policy.
pub(crate) fn native_spec_for_id(id: &culprit_model::EngineId) -> &'static dyn NativeEngineSpec {
    culprit_model::record_native_lookup();
    use culprit_portable_roster::engine_ids::*;
    if *id == MSSQL {
        &super::mssql::Mssql
    } else if *id == POSTGRES {
        &super::postgres::Postgres
    } else if *id == YUGABYTE {
        &super::yugabyte::Yugabyte
    } else if *id == MYSQL {
        &super::mysql::Mysql
    } else if *id == SQLITE {
        &super::sqlite::Sqlite
    } else if *id == CLICKHOUSE {
        &super::clickhouse::ClickHouse
    } else {
        &UNREGISTERED_NATIVE_SPEC
    }
}

struct UnregisteredNativeSpec;

static UNREGISTERED_NATIVE_SPEC: UnregisteredNativeSpec = UnregisteredNativeSpec;

impl NativeEngineSpec for UnregisteredNativeSpec {
    fn snapshot_opt_in_sources(&self, _: crate::SnapshotOptIn) -> &'static [&'static str] {
        &[]
    }

    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::Unavailable { explanation: culprit_model::key!("view.dashboard.waits.none"), source: None }
    }

    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        change.separate_index(|| {
            culprit_model::t!("common.widen_index.no_include", engine = change.server().engine.as_str())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::native_spec;

    #[test]
    fn a_custom_owner_has_no_native_catalog() {
        let roster = culprit_portable_roster::builtin_roster();
        let profile = roster.engines().next().unwrap().spec();
        let id = Box::leak(Box::new(culprit_model::EngineId::from_static("fixture-owner")));
        let profile = Box::leak(Box::new(culprit_model::Profile { id, ..*profile }));
        let roster = culprit_model::Roster::new([&*profile], &[]).unwrap();
        let owner = roster.require(id).unwrap();
        assert!(native_spec(owner).editor_catalog_queries().is_none());
        assert!(!native_spec(owner).requires_local_catalog_owner_without_incarnation());
    }
}
