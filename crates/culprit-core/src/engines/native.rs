use super::EditorCatalogQueries;
#[cfg(feature = "telemetry")]
use super::{ExistingIndexAdvice, ExistingIndexChange, MissingWaitEvidence, OperationalDashboard, SettingChange};
use crate::Engine;

/// Source-owned evidence, catalogs, and native admission for one engine.
pub trait NativeEngineSpec: Send + Sync {
    /// Portable policy for canonical reconstruction of original native records.
    #[doc(hidden)]
    fn record_profile(&self) -> Option<&'static super::Profile> {
        None
    }

    fn editor_catalog_queries(&self) -> Option<EditorCatalogQueries> {
        None
    }

    /// Configuration decisions and wording from the admitted native owner.
    #[cfg(feature = "telemetry")]
    fn configuration_cases<'s>(
        &self,
        _snapshot: &'s crate::SnapshotDraft,
        _access: crate::EngineAccess,
        _plans: crate::CheckPlans<'_>,
    ) -> Vec<crate::analysis::ConfigCase<'s>> {
        Vec::new()
    }

    #[cfg(feature = "telemetry")]
    fn read_committed_snapshot_off(&self, _snapshot: &crate::SnapshotDraft) -> bool {
        false
    }

    #[cfg(feature = "telemetry")]
    fn permits_table_index_advice(&self, _snapshot: &crate::SnapshotDraft, _schema: &str, _table: &str) -> bool {
        true
    }

    /// Statistics age rules supplied by the native owner for a selected catalog.
    #[cfg(feature = "telemetry")]
    fn stale_statistics(
        &self,
        _snapshot: &crate::SnapshotDraft,
    ) -> Vec<culprit_check_kit::statistics::StaleStatistics> {
        Vec::new()
    }

    #[cfg(feature = "telemetry")]
    fn automatic_statistics_updates(&self, _snapshot: &crate::SnapshotDraft) -> bool {
        false
    }

    /// Native worker queue and source-qualified accumulated waits.
    #[cfg(feature = "telemetry")]
    fn worker_queue(
        &self,
        _snapshot: &crate::SnapshotDraft,
        _access: crate::EngineAccess,
    ) -> Option<culprit_check_kit::worker_queue::WorkerQueue> {
        None
    }

    /// Ordered archive coverage placeholders contributed by this native owner.
    #[cfg(feature = "telemetry")]
    fn archive_placeholder_sources(&self) -> &'static [&'static str] {
        &[]
    }

    /// Source IDs the built-in collector reports in response to this request.
    /// An empty slice means the collector leaves accounting to the scan backstop.
    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_sources(&self, opt_in: crate::SnapshotOptIn) -> &'static [&'static str];

    /// Whether the engine's typed snapshot evidence accounts for this request without a top-level source outcome.
    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_has_evidence(&self, _opt_in: crate::SnapshotOptIn, _snapshot: &crate::SnapshotDraft) -> bool {
        false
    }

    #[cfg(feature = "telemetry")]
    fn missing_wait_evidence(&self) -> MissingWaitEvidence;

    #[cfg(feature = "telemetry")]
    fn operational_dashboard(&self) -> OperationalDashboard;

    /// Fixed native counter vocabulary is source-owned, not inferred by common consumers from an engine name.
    #[cfg(feature = "telemetry")]
    fn performance_counters(&self) -> Option<&'static crate::telemetry::PerformanceCounterProfile> {
        None
    }

    /// Only the native source owner defines connection-counter populations and optional same-read clocks.
    #[cfg(feature = "telemetry")]
    fn connection_outcome_profile(
        &self,
        _source: &str,
        _counters: &crate::telemetry::NativeCounterSet,
    ) -> Option<crate::ConnectionOutcomeProfile> {
        None
    }

    /// Source-owned native statement qualifiers may identify a compute member. A scope label, endpoint or query
    /// identifier alone cannot supply that identity; the enclosing read must independently qualify its epoch.
    fn statement_counter_member(
        &self,
        _identity: &crate::telemetry::NativeQueryIdentity,
    ) -> Option<crate::telemetry::SharedResourceIdentity> {
        None
    }

    /// Additional native retry counts from a qualified statement row. Engines without this evidence leave it absent.
    #[cfg(feature = "telemetry")]
    fn statement_retries(
        &self,
        _source: &str,
        _sample: &crate::telemetry::StatementCounterSample,
    ) -> Option<crate::statement_work_report::StatementRetryCounts> {
        None
    }

    /// Retry accounting for a recorded query population with a native identity.
    #[cfg(feature = "telemetry")]
    fn query_retries(
        &self,
        _query: &crate::QueryStat,
    ) -> Option<(crate::telemetry::SharedResourceIdentity, crate::statement_work_report::StatementRetryCounts)> {
        None
    }

    /// Native wait that observes a stalled result transfer. Only a source that declares it can produce that signal.
    #[cfg(feature = "telemetry")]
    fn client_result_output_wait_type(&self) -> Option<&'static str> {
        None
    }

    /// Meaning of an individual source-native wait type, independently of translated category labels.
    #[cfg(feature = "telemetry")]
    fn native_wait_mechanism(&self, native_type: &str) -> Option<crate::telemetry::WaitMechanism> {
        (self.client_result_output_wait_type() == Some(native_type))
            .then_some(crate::telemetry::WaitMechanism::ClientResultOutput)
    }

    /// Broad wait class for an individual source-native wait type when its mechanism does not already imply one.
    #[cfg(feature = "telemetry")]
    fn native_wait_class(&self, _native_type: &str) -> Option<crate::telemetry::WaitClass> {
        None
    }

    /// Exact endpoint task-wait meaning, independent of a plan operator or a causal diagnosis.
    #[cfg(feature = "telemetry")]
    fn execution_task_wait(&self, _native_type: &str) -> Option<crate::telemetry::ExecutionTaskWaitKind> {
        None
    }

    /// Exact native commit-stage meaning, separate from historical wait-counter classification.
    #[cfg(feature = "telemetry")]
    fn commit_wait_stage(&self, native_type: &str) -> Option<crate::CommitPipelineStage> {
        match self.native_wait_mechanism(native_type) {
            Some(crate::telemetry::WaitMechanism::LogRateGovernance(component)) => {
                Some(crate::CommitPipelineStage::RateGovernance { component: Some(component) })
            }
            _ => None,
        }
    }

    /// Native log-counter meaning. Source/type/unit/reset/scope are preserved by the pure consumer.
    #[cfg(feature = "telemetry")]
    fn commit_counter_kind(
        &self,
        _source: &str,
        _set: &crate::telemetry::NativeCounterSet,
        _counter: &crate::telemetry::NativeCounterSample,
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
    #[cfg(feature = "telemetry")]
    fn normalize_native_settings_version(
        &self,
        _format: crate::telemetry::NativeSettingsFormat,
        _raw_version: &str,
    ) -> Option<String> {
        None
    }

    /// A safe edit of the recorded definition, or the reason a separate index is needed.
    #[cfg(feature = "telemetry")]
    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice;

    /// Engine-specific explanatory notes for the Waits report.
    #[cfg(feature = "telemetry")]
    fn wait_report_notes(
        &self,
        _snapshot: &crate::SnapshotDraft,
        _scope: crate::WaitScope,
        _io_timing_change: Option<&SettingChange>,
    ) -> Vec<String> {
        Vec::new()
    }

    /// Attach prior-scan baselines to engine-specific operational observations when comparing two snapshots.
    #[cfg(feature = "telemetry")]
    fn compare_engine_observations(&self, _previous: &crate::SnapshotDraft, _current: &mut crate::SnapshotDraft) {}

    /// Baseline reading recorded on an engine-specific operational observation, if any.
    #[cfg(feature = "telemetry")]
    fn snapshot_baseline_reference<'a>(
        &self,
        _snapshot: &'a crate::SnapshotDraft,
    ) -> Option<&'a crate::operations::CounterReading> {
        None
    }

    /// When `Some(note)`, `table_ddl` emits only a captured original table definition or `note` (never synthesized DDL).
    #[cfg(feature = "telemetry")]
    fn table_ddl_captured_only(&self) -> Option<crate::i18n::Message> {
        None
    }

    /// Primary-key column list rendered inside `CONSTRAINT ... PRIMARY KEY (...)` in synthesized `CREATE TABLE` DDL.
    #[cfg(feature = "telemetry")]
    fn table_ddl_primary_key_columns(&self, pk: &crate::IndexStat, quote: &dyn Fn(&str) -> String) -> String {
        pk.columns.iter().map(|c| quote(crate::dialect::strip_asc_desc(c).0)).collect::<Vec<_>>().join(", ")
    }

    /// Trailing storage/distribution clause appended before `;` on synthesized `CREATE TABLE` DDL (`YugabyteDB`).
    #[cfg(feature = "telemetry")]
    fn table_ddl_table_suffix(&self, _table: &crate::TableStat) -> String {
        String::new()
    }

    /// Optional explanatory comment emitted ahead of `CREATE TABLE` in `TableDdl` (`YugabyteDB`).
    #[cfg(feature = "telemetry")]
    fn table_ddl_leading_note(&self, _table: &crate::TableStat) -> Option<crate::i18n::Message> {
        None
    }

    /// Whether `table_ddl` skips secondary indexes that have no captured `CREATE INDEX` definition (`SQLite`).
    #[cfg(feature = "telemetry")]
    fn table_ddl_skips_undefined_secondary_indexes(&self) -> bool {
        false
    }
}

#[cfg(feature = "telemetry")]
pub(crate) fn retained_settings_product_id(format: crate::telemetry::NativeSettingsFormat) -> &'static str {
    use crate::telemetry::NativeSettingsFormat;

    match format {
        NativeSettingsFormat::PostgresSettings => super::postgres::PRIMARY_PRODUCT.id,
        NativeSettingsFormat::MysqlGlobalVariables => super::mysql::PRIMARY_PRODUCT.id,
        NativeSettingsFormat::MariaDbGlobalVariables => super::mysql::MARIADB_PRODUCT.id,
        NativeSettingsFormat::MssqlSettings | NativeSettingsFormat::AzureSqlManagedInstanceSettings => {
            super::mssql::PRIMARY_PRODUCT.id
        }
    }
}

/// The label of a recorded capability. Branded capabilities identify their own contribution.
#[cfg(feature = "telemetry")]
pub fn recorded_capability_label(capability: crate::Capability) -> String {
    use crate::Capability;
    let profile = match capability {
        Capability::QueryStore | Capability::Showplan => Some(&culprit_mssql_portable::PROFILE),
        Capability::PgStatStatements => Some(&culprit_postgres_portable::PROFILE),
        Capability::PerformanceSchema => Some(&culprit_mysql_portable::PROFILE),
        Capability::ClickHouseQueryLog => Some(&culprit_clickhouse_portable::PROFILE),
        _ => None,
    };
    capability.label_for_profile(profile)
}

pub fn native_spec(engine: Engine) -> &'static dyn NativeEngineSpec {
    let id = engine.id();
    native_spec_for_id(&id)
}

/// Dispatch source-native facts for a typed wire owner without reading its portable policy.
pub(crate) fn native_spec_for_id(id: &crate::EngineId) -> &'static dyn NativeEngineSpec {
    #[cfg(any(test, feature = "test-support"))]
    super::lookup_observer::native();
    use super::ids::*;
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
    #[cfg(feature = "telemetry")]
    fn snapshot_opt_in_sources(&self, _: crate::SnapshotOptIn) -> &'static [&'static str] {
        &[]
    }

    #[cfg(feature = "telemetry")]
    fn missing_wait_evidence(&self) -> MissingWaitEvidence {
        MissingWaitEvidence::Unavailable { explanation: crate::key!("view.dashboard.waits.none"), source: None }
    }

    #[cfg(feature = "telemetry")]
    fn operational_dashboard(&self) -> OperationalDashboard {
        OperationalDashboard::ReplicaLag {
            empty_status: crate::TileStatus::Unavailable,
            empty_message: crate::key!("view.dashboard.replication.unreadable"),
        }
    }

    #[cfg(feature = "telemetry")]
    fn modify_existing_index(&self, change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
        change.separate_index(|| crate::t!("common.widen_index.no_include", engine = change.server().engine.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_custom_owner_has_no_native_catalog() {
        let roster = culprit_portable_roster::builtin_roster();
        let profile = roster.engines().next().unwrap().spec();
        let id = Box::leak(Box::new(crate::EngineId::from_static("fixture-owner")));
        let profile = Box::leak(Box::new(crate::Profile { id, ..*profile }));
        let roster = crate::Roster::new([&*profile], &[]).unwrap();
        let owner = roster.require(id).unwrap();
        assert!(native_spec(owner).editor_catalog_queries().is_none());
        assert!(!native_spec(owner).requires_local_catalog_owner_without_incarnation());
    }
}
