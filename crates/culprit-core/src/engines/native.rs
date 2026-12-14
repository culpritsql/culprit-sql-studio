use super::OperationalDashboard;
use culprit_model::Engine;
use culprit_model::redact::ReplicaStatuses;
use culprit_model::reports::dashboard::TileStatus;
use culprit_protocol::editor::EditorCatalogQueries;
use culprit_protocol::scan_sources::{OptionalSources, ScanSources};

pub(crate) type RedactedResourceCounters = (
    Option<(&'static str, culprit_model::i18n::Message)>,
    &'static str,
    culprit_model::i18n::Message,
    culprit_model::Result<Vec<culprit_model::native_counters::NativeCounterSet>>,
);

/// Source-owned evidence, catalogs, and native admission for one engine.
pub trait NativeEngineSpec: Send + Sync {
    /// The catalog layout determines which observations can prove a partition expiry.
    fn partition_policy(&self) -> Option<culprit_check_kit::partition_tail::PartitionPolicy> {
        None
    }

    /// An engine must opt into comparing its retained plan measurements.
    fn plan_recovery(
        &self,
        _baseline: &culprit_model::reports::digest::PlanBaseline,
        _current: &crate::SnapshotDraft,
    ) -> culprit_checks::views::verification::PlanRecovery {
        culprit_checks::views::verification::PlanRecovery::Unsupported
    }

    /// Only owners with a request-scoped page counter may interpret a live value.
    fn explain_request_pages(&self, _pages: &str) -> culprit_model::Result<crate::actual::RequestPageReport> {
        Err(culprit_model::error::Error::invalid(culprit_model::t!("collection.invalid_source")))
    }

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

    fn replica_statuses(&self, _role: culprit_model::resources::ReplicaRole) -> ReplicaStatuses {
        ReplicaStatuses::default()
    }

    /// Only the owner of the recorded code can rebuild its public name from the catalog.
    fn public_statement_error(&self, _profile: &culprit_model::Profile, _error: &str) -> Option<String> {
        None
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

    /// Only an engine with a known sampling clock can grade a utilization series.
    fn refresh_resource_signals(
        &self,
        _samples: &[crate::ResourceSample],
        _taken_at: &str,
        _minutes: Option<u32>,
        _pressure: &mut Option<crate::Pressure>,
    ) {
    }

    /// Engine-declared message key (`since`, `key`) explaining why an unread index backing a foreign
    /// key cannot be dropped when the storage engine requires a backing index.
    fn required_foreign_key_index_note(&self) -> Option<culprit_model::i18n::CatalogKey<'static>> {
        None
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
    fn supplies_setting_evidence(
        &self,
        setting: &culprit_protocol::settings::SettingObservation,
        subject: &str,
    ) -> bool {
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
        _source: crate::ResolvedSnapshot<'s>,
    ) -> culprit_model::error::Result<Option<Box<dyn culprit_check_kit::Check + 's>>> {
        Ok(None)
    }

    /// Only owners with a native optimizer request source contribute these candidates.
    fn optimizer_candidates(
        &self,
        _source: crate::ResolvedSnapshot<'_>,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
        _findings: &culprit_check_kit::index_findings::links::CatalogLinks<'_>,
    ) -> Vec<culprit_model::reports::advice::IndexCandidate> {
        Vec::new()
    }

    fn permits_table_index_advice(&self, _snapshot: &crate::SnapshotDraft, _schema: &str, _table: &str) -> bool {
        true
    }

    /// Native worker queue and source-qualified accumulated waits.
    fn worker_queue(
        &self,
        _snapshot: &crate::SnapshotDraft,
        _access: culprit_model::engine_access::EngineAccess,
    ) -> Option<culprit_check_kit::worker_queue::WorkerQueue> {
        None
    }

    /// The same declaration accounts for the live scan and archived coverage.
    fn scan_sources(&self) -> &'static ScanSources<&'static [&'static str]>;

    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str] {
        opt_in.sources(&self.scan_sources().optional)
    }

    /// Whether the engine's typed snapshot evidence accounts for this request without a top-level source outcome.
    fn snapshot_opt_in_has_evidence(&self, _opt_in: crate::SnapshotOptIn, _snapshot: &crate::SnapshotDraft) -> bool {
        false
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules;

    fn observe_request_waits(&self, observation: crate::telemetry::RequestWaitObservation<'_>) {
        observation.record(None, []);
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy;

    fn operational_dashboard(
        &self,
        input: &OperationalDashboard<'_>,
    ) -> culprit_checks::views::dashboard::health::OperationalTiles {
        input.readings.replica_lag(
            &input.findings,
            None,
            TileStatus::Unavailable,
            culprit_model::key!("view.dashboard.replication.unreadable"),
        )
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

    /// Only a native measurement owner can publish a retry breakdown and its associated metrics.
    fn statement_retries(
        &self,
        _point: &culprit_protocol::StatementPoint<'_>,
    ) -> Option<(crate::StatementRetryCounts, Vec<culprit_model::Metric>)> {
        None
    }

    /// A reason count alone cannot establish that the overall retry count was measured.
    fn has_statement_retry_total(&self, _query: &crate::QueryStat) -> bool {
        false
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

    /// Whether un-incarnated database captures require an explicit local member/owner witness before pairing catalogs.
    fn requires_local_catalog_owner_without_incarnation(&self) -> bool {
        false
    }

    /// Whether target-level schema catalogs (`Tables`, `Indexes`, `Columns`, etc., excluding node-local `Settings`)
    /// apply across node-partitioned captures within the same cluster incarnation.
    fn shares_cluster_catalog_across_nodes(&self) -> bool {
        false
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
    fn table_ddl_source(
        &self,
        _table: &crate::TableStat,
        _primary_key: Option<&crate::IndexStat>,
    ) -> culprit_model::catalog::TableDdlSource {
        culprit_model::catalog::TableDdlSource::catalog()
    }

    /// The target catalog must support the source index's definition before drift can offer SQL.
    fn permits_drift_index(&self, _target: Option<&crate::TableStat>, _source: &crate::IndexStat) -> bool {
        true
    }

    fn accepts_operational_space_sample(&self) -> bool {
        false
    }

    fn claims_counter_set(&self, _sample: &culprit_model::native_counters::NativeCounterSet, _source: &str) -> bool {
        false
    }

    fn valid_portable_counter_set(
        &self,
        sample: &culprit_model::native_counters::NativeCounterSet,
        observed: &culprit_protocol::ObservedSample<'_>,
    ) -> bool {
        observed.scope == sample.scope && sample.is_valid() && sample.key().is_ok_and(|key| key == observed.key)
    }

    fn unscoped_operational_sample_verdict(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _row: &crate::Observation,
    ) -> culprit_model::Result<Option<bool>> {
        Ok(None)
    }

    fn accepts_query_history_properties(&self, history: &culprit_protocol::QueryHistoryDescription) -> bool {
        !history.native_properties.contains_key("page_server_reads")
    }

    fn runtime_page_reads_match_history(
        &self,
        row: &crate::telemetry::RuntimeMeasurement,
        history: Option<&culprit_protocol::QueryHistoryDescription>,
    ) -> bool {
        row.page_server_reads.is_none() && history.is_none_or(|history| self.accepts_query_history_properties(history))
    }

    fn claims_settings_source(&self, _source: &str) -> bool {
        false
    }

    fn permits_settings_source(&self, _source: &str, _subject: &culprit_protocol::CollectionSubject) -> bool {
        false
    }

    fn accepts_setting(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        row: &culprit_protocol::settings::SettingObservation,
    ) -> bool {
        row.is_valid()
            && row.scope != culprit_model::MeasurementScope::Pool
            && !<dyn NativeEngineSpec>::any_engine_claims_settings_source(&row.source)
    }

    fn wait_counter_fits_source(
        &self,
        _row: &culprit_protocol::wait_semantics::WaitCounterObservation,
        _source: &crate::telemetry::CollectionDescription,
    ) -> bool {
        false
    }

    fn has_positive_worker_queue(&self, _row: &crate::Observation) -> bool {
        false
    }

    fn prepare_operational_publication(
        &self,
        _row: &crate::Observation,
        _document: &mut serde_json::Value,
    ) -> culprit_model::Result<()> {
        Ok(())
    }

    fn restore_published_observation(
        &self,
        _source: &crate::telemetry::CollectionDescription,
        _kind: &str,
        _details: &mut serde_json::Value,
    ) -> culprit_model::Result<()> {
        Ok(())
    }

    fn owns_database_replication(&self) -> bool {
        false
    }

    fn settings_acquisition_uses_execution_partition(&self) -> bool {
        false
    }

    fn reports_sql_agent_step(&self) -> bool {
        false
    }

    fn withholds_replication_topology_source(&self, _source: &str) -> bool {
        false
    }

    fn redact_workload_page_server_reads(&self, snapshot: &mut crate::SnapshotDraft) -> culprit_model::Result<()> {
        let mut present = false;
        if let Some(workload) = &mut snapshot.workload {
            for plan in workload.queries.iter_mut().flat_map(|query| &mut query.plans) {
                if plan.page_server_reads.take().is_some() {
                    present = true;
                }
            }
        }
        if present { Err(culprit_model::error_detail::CollectionStop::InvalidPage.error()) } else { Ok(()) }
    }

    fn redact_snapshot_resource_counters(
        &self,
        counters: Vec<culprit_model::native_counters::NativeCounterSet>,
        _profile: &culprit_model::Profile,
        lookup: &culprit_model::StampLookup<'_>,
    ) -> RedactedResourceCounters {
        let redacted = culprit_model::redact::redact_resource_counters(counters, "", |_| Ok(false), lookup);
        (None, crate::source_id::RESOURCES, culprit_model::message!("collection.invalid_source"), redacted)
    }

    fn redact_snapshot_tuning(
        &self,
        tuning: &mut Option<culprit_mssql::workload_advice::TuningAdvice>,
        _grammar: &culprit_model::GrammarProfile,
    ) {
        *tuning = None;
    }

    fn redact_snapshot_statement_grants(
        &self,
        grants: &mut Vec<crate::telemetry::StatementGrantSnapshot>,
        _grammar: &culprit_model::GrammarProfile,
        _lookup: &culprit_model::StampLookup<'_>,
    ) {
        grants.clear();
    }

    fn claims_generic_section(&self, _id: &str) -> bool {
        false
    }

    fn permits_generic_section(&self, id: &str) -> bool {
        self.claims_generic_section(id) || !<dyn NativeEngineSpec>::any_engine_claims_generic_section(id)
    }

    fn permits_failure_history_target(&self, _target: &culprit_protocol::CollectionTarget, _source: &str) -> bool {
        false
    }

    fn requires_operational_scope(&self, _target: &culprit_protocol::CollectionTarget) -> bool {
        false
    }

    fn claims_scoped_sample_history_source(&self, _source: &str) -> bool {
        false
    }

    fn permits_unidentified_failure_member(
        &self,
        _target: &culprit_protocol::CollectionTarget,
        _partition: &culprit_protocol::SourcePartition,
        _source: &str,
    ) -> bool {
        false
    }

    fn local_resource_accepts_partition(
        &self,
        _snapshot: &crate::telemetry::StateSnapshotDescription,
        _target: &culprit_protocol::CollectionTarget,
        _partition: &culprit_protocol::SourcePartition,
    ) -> bool {
        false
    }

    fn focused_references_complete(
        &self,
        source: &crate::telemetry::CollectionDescription,
        _references: &crate::telemetry::ObservationReferences,
    ) -> bool {
        source.focused_request_memory_result().is_none() && source.focused_compilation_admission().is_none()
    }

    fn claims_replication_view(&self, _source: &str) -> bool {
        false
    }

    fn requires_engine_replication_fact(&self, _source: &str) -> bool {
        false
    }

    fn replication_topology_coverage_valid(
        &self,
        _source: &culprit_model::coverage::StateSourceCoverage,
        has_topology: bool,
    ) -> bool {
        !has_topology
    }

    fn retained_plan_matches_request(
        &self,
        _provenance: &culprit_mssql::plan_cache::retained::RetainedPlanProvenance,
        _request: &culprit_protocol::RetainedActualPlanRequest,
    ) -> bool {
        false
    }

    fn project_settings_format(
        &self,
        _format: crate::telemetry::NativeSettingsFormat,
        _observation: &culprit_protocol::settings::SettingObservation,
    ) -> Option<culprit_model::catalog::Setting> {
        None
    }

    fn settings_format_product_version(
        &self,
        _format: crate::telemetry::NativeSettingsFormat,
        _version: &str,
    ) -> Option<(&'static str, String)> {
        None
    }

    fn settings_format_product_label(
        &self,
        _format: crate::telemetry::NativeSettingsFormat,
        product: &culprit_model::products::ProductDescriptor,
        version: &str,
    ) -> String {
        format!("{} {version}", product.label)
    }

    fn qualifies_query_history_owner(
        &self,
        _name: &str,
        _target: &culprit_protocol::CollectionTarget,
        _partition: &culprit_protocol::SourcePartition,
        _owner: Option<&culprit_protocol::NativeReadContext>,
    ) -> std::result::Result<(), culprit_protocol::DiagnosticInputIneligibility> {
        Err(culprit_protocol::DiagnosticInputIneligibility::UnsupportedSource)
    }

    fn qualifies_query_history_namespace(
        &self,
        _name: &str,
        _target: &culprit_protocol::CollectionTarget,
        _partition: &culprit_protocol::SourcePartition,
    ) -> std::result::Result<(), culprit_protocol::DiagnosticInputIneligibility> {
        Err(culprit_protocol::DiagnosticInputIneligibility::UnsupportedSource)
    }

    fn qualifies_operational_diagnostic_source(
        &self,
        _target: &culprit_protocol::CollectionTarget,
        _partition: &culprit_protocol::SourcePartition,
        _source: &str,
    ) -> Option<std::result::Result<(), culprit_protocol::DiagnosticInputIneligibility>> {
        None
    }

    fn qualifies_database_failure_events(
        &self,
        _target: &culprit_protocol::CollectionTarget,
        _partition: &culprit_protocol::SourcePartition,
        _source: &str,
    ) -> std::result::Result<(), culprit_protocol::DiagnosticInputIneligibility> {
        Err(culprit_protocol::DiagnosticInputIneligibility::SharedOwnershipUnavailable)
    }
}

impl dyn NativeEngineSpec {
    pub(crate) fn with_engine<R>(id: &culprit_model::EngineId, f: impl FnOnce(&dyn NativeEngineSpec) -> R) -> R {
        use culprit_portable_roster::engine_ids::*;
        let spec: &dyn NativeEngineSpec = if *id == MSSQL {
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
        };
        f(spec)
    }

    pub(crate) fn any_engine_claims_scoped_sample_history_source(source: &str) -> bool {
        let specs: [&dyn NativeEngineSpec; 6] = [
            &super::mssql::Mssql,
            &super::postgres::Postgres,
            &super::yugabyte::Yugabyte,
            &super::mysql::Mysql,
            &super::sqlite::Sqlite,
            &super::clickhouse::ClickHouse,
        ];
        specs.into_iter().any(|spec| spec.claims_scoped_sample_history_source(source))
    }

    pub(crate) fn claimed_replication_view_owner(source: &str) -> Option<culprit_model::EngineId> {
        use culprit_portable_roster::engine_ids::*;
        let mut claimed = None;
        for (id, spec) in [
            (MSSQL, &super::mssql::Mssql as &dyn NativeEngineSpec),
            (POSTGRES, &super::postgres::Postgres),
            (YUGABYTE, &super::yugabyte::Yugabyte),
            (MYSQL, &super::mysql::Mysql),
            (SQLITE, &super::sqlite::Sqlite),
            (CLICKHOUSE, &super::clickhouse::ClickHouse),
        ] {
            if spec.claims_replication_view(source) {
                if claimed.is_some() {
                    return None;
                }
                claimed = Some(id);
            }
        }
        claimed
    }

    pub(crate) fn any_engine_requires_replication_fact(source: &str) -> bool {
        let specs: [&dyn NativeEngineSpec; 6] = [
            &super::mssql::Mssql,
            &super::postgres::Postgres,
            &super::yugabyte::Yugabyte,
            &super::mysql::Mysql,
            &super::sqlite::Sqlite,
            &super::clickhouse::ClickHouse,
        ];
        specs.into_iter().any(|spec| spec.requires_engine_replication_fact(source))
    }

    pub(crate) fn replication_coverage_fits_topology(
        owner: Option<&culprit_model::EngineId>,
        source: &culprit_model::coverage::StateSourceCoverage,
        has_topology: bool,
    ) -> bool {
        match owner {
            Some(engine) => {
                Self::with_engine(engine, |spec| spec.replication_topology_coverage_valid(source, has_topology))
            }
            None => {
                let specs: [&dyn NativeEngineSpec; 6] = [
                    &super::mssql::Mssql,
                    &super::postgres::Postgres,
                    &super::yugabyte::Yugabyte,
                    &super::mysql::Mysql,
                    &super::sqlite::Sqlite,
                    &super::clickhouse::ClickHouse,
                ];
                !has_topology && specs.into_iter().all(|spec| spec.replication_topology_coverage_valid(source, false))
            }
        }
    }
    pub(crate) fn any_engine_claims_generic_section(id: &str) -> bool {
        let specs: [&dyn NativeEngineSpec; 6] = [
            &super::mssql::Mssql,
            &super::postgres::Postgres,
            &super::yugabyte::Yugabyte,
            &super::mysql::Mysql,
            &super::sqlite::Sqlite,
            &super::clickhouse::ClickHouse,
        ];
        specs.into_iter().any(|spec| spec.claims_generic_section(id))
    }
    pub(crate) fn claimed_counter_set_owner(
        sample: &culprit_model::native_counters::NativeCounterSet,
        source: &str,
    ) -> Option<culprit_model::EngineId> {
        use culprit_portable_roster::engine_ids::*;
        let mut claimed = None;
        for (id, spec) in [
            (MSSQL, &super::mssql::Mssql as &dyn NativeEngineSpec),
            (POSTGRES, &super::postgres::Postgres),
            (YUGABYTE, &super::yugabyte::Yugabyte),
            (MYSQL, &super::mysql::Mysql),
            (SQLITE, &super::sqlite::Sqlite),
            (CLICKHOUSE, &super::clickhouse::ClickHouse),
        ] {
            if spec.claims_counter_set(sample, source) {
                if claimed.is_some() {
                    return None;
                }
                claimed = Some(id);
            }
        }
        claimed
    }

    pub(crate) fn portable_counter_set_is_valid(
        sample: &culprit_model::native_counters::NativeCounterSet,
        observed: &culprit_protocol::ObservedSample<'_>,
    ) -> bool {
        if observed.scope != sample.scope || !sample.is_valid() || !sample.key().is_ok_and(|key| key == observed.key) {
            return false;
        }
        let specs: [&dyn NativeEngineSpec; 6] = [
            &super::mssql::Mssql,
            &super::postgres::Postgres,
            &super::yugabyte::Yugabyte,
            &super::mysql::Mysql,
            &super::sqlite::Sqlite,
            &super::clickhouse::ClickHouse,
        ];
        let mut matched = None;
        for spec in specs {
            if spec.claims_counter_set(sample, observed.source) {
                if matched.is_some() {
                    return false;
                }
                matched = Some(spec);
            }
        }
        matched.is_none_or(|spec| spec.valid_portable_counter_set(sample, observed))
    }

    pub(crate) fn any_engine_claims_settings_source(source: &str) -> bool {
        let specs: [&dyn NativeEngineSpec; 6] = [
            &super::mssql::Mssql,
            &super::postgres::Postgres,
            &super::yugabyte::Yugabyte,
            &super::mysql::Mysql,
            &super::sqlite::Sqlite,
            &super::clickhouse::ClickHouse,
        ];
        specs.into_iter().any(|spec| spec.claims_settings_source(source))
    }

    pub(crate) fn permits_any_settings_source(source: &str, subject: &culprit_protocol::CollectionSubject) -> bool {
        if let culprit_protocol::CollectionSubject::Shared { resource } = subject {
            return native_spec_for_id(&resource.engine).permits_settings_source(source, subject);
        }
        let specs: [&dyn NativeEngineSpec; 6] = [
            &super::mssql::Mssql,
            &super::postgres::Postgres,
            &super::yugabyte::Yugabyte,
            &super::mysql::Mysql,
            &super::sqlite::Sqlite,
            &super::clickhouse::ClickHouse,
        ];
        specs.into_iter().any(|spec| spec.permits_settings_source(source, subject))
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
    fn scan_sources(&self) -> &'static ScanSources<&'static [&'static str]> {
        &ScanSources { archive: &[], retained_plans: None, optional: OptionalSources::NONE }
    }

    fn wait_rules(&self) -> &'static culprit_protocol::wait_semantics::WaitRules {
        &culprit_protocol::wait_semantics::WaitRules::NONE
    }

    fn waits(&self) -> &'static culprit_check_kit::wait_policy::WaitPolicy {
        &culprit_check_kit::wait_policy::WaitPolicy::UNAVAILABLE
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
