//! SQL Server's configured, effective and secondary values retain their own origin.
use crate::{query_store::options::OptionNature, read_sources, resources::pool::settings};
use culprit_model::{
    MeasurementScope,
    catalog::{MAX_NATIVE_SETTING_VALUE_BYTES, Setting},
    ids::valid_evidence_key,
};
use culprit_protocol::settings::{SettingDefaultSource, SettingNature, SettingObservation};

pub(crate) const QUERY_STORE_PREFIX: &str = "query_store_options.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsCatalog {
    Database,
    Scoped,
    Server,
    QueryStore,
    Pool,
}

impl SettingsCatalog {
    pub fn source(self) -> &'static str {
        match self {
            Self::Database => read_sources::catalog::DATABASE_SETTINGS.id,
            Self::Scoped => read_sources::catalog::SCOPED_SETTINGS.id,
            Self::Server => read_sources::catalog::SERVER_SETTINGS.id,
            Self::QueryStore => read_sources::query_store::QUERY_STORE_SETTINGS.id,
            Self::Pool => settings::MSSQL_POOL_SETTINGS_SOURCE,
        }
    }

    pub fn namespace(self) -> &'static str {
        match self {
            Self::Database => "sys.databases",
            Self::Scoped => "sys.database_scoped_configurations",
            Self::Server => "sys.configurations",
            Self::QueryStore => "sys.database_query_store_options",
            Self::Pool => settings::MSSQL_POOL_SETTINGS_NAMESPACE,
        }
    }

    pub fn scope(self) -> MeasurementScope {
        match self {
            Self::Server => MeasurementScope::Server,
            Self::Pool => MeasurementScope::Pool,
            Self::Database | Self::Scoped | Self::QueryStore => MeasurementScope::Database,
        }
    }

    /// A retained ordinary setting must have the same catalog identity as a live row.
    pub fn recorded(row: &SettingObservation) -> Option<Self> {
        if !row.is_valid() || row.nature == SettingNature::Unknown {
            return None;
        }
        [Self::Database, Self::Scoped, Self::Server, Self::QueryStore].into_iter().find(|catalog| {
            catalog.source() == row.source && catalog.namespace() == row.namespace && catalog.scope() == row.scope
        })
    }

    fn application_scope(self) -> Option<&'static str> {
        match self.scope() {
            MeasurementScope::Server => Some("server"),
            MeasurementScope::Database => Some("database"),
            _ => None,
        }
    }

    /// Configuration changes need a single authoritative reading at the scope
    /// that owns the option. Contradictions and unsupported values prove neither state.
    pub(crate) fn switch(self, settings: &[Setting], name: &str) -> Option<bool> {
        let mut matched = settings.iter().filter(|row| row.name.eq_ignore_ascii_case(name));
        let option = matched.next()?;
        if option.scope != self.application_scope()? || matched.next().is_some() {
            return None;
        }
        if option.is_off() {
            return Some(false);
        }
        matches!(option.value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes").then_some(true)
    }

    /// The server catalog reports configured and effective values separately.
    /// Pool measurements have their own context and cannot act as ordinary settings.
    pub fn application(
        self,
        name: &str,
        configured: Option<&str>,
        effective: Option<&str>,
        default_value: Option<&str>,
    ) -> Option<Setting> {
        let value = if self == Self::Server { effective? } else { configured? };
        let scope = self.application_scope()?;
        Some(Setting {
            name: if self == Self::QueryStore { format!("{QUERY_STORE_PREFIX}{name}") } else { name.to_owned() },
            value: value.to_owned(),
            default_value: default_value.map(str::to_owned),
            scope: scope.into(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingRow {
    pub catalog: SettingsCatalog,
    pub name: String,
    pub nature: OptionNature,
    pub value: Option<String>,
    pub value_in_use: Option<String>,
    pub value_for_secondary: Option<String>,
    pub native_is_default: Option<bool>,
    pub engine_default: Option<String>,
}

impl From<OptionNature> for SettingNature {
    fn from(nature: OptionNature) -> Self {
        match nature {
            OptionNature::Configuration => Self::Configuration,
            OptionNature::State => Self::State,
            OptionNature::Measurement => Self::Measurement,
        }
    }
}

impl From<SettingRow> for SettingObservation {
    fn from(row: SettingRow) -> Self {
        let default_value = row.default_value().map(str::to_owned);
        let default_source = match (&default_value, row.native_is_default) {
            (None, _) => SettingDefaultSource::Unknown,
            (Some(_), Some(true)) => SettingDefaultSource::NativeFlag,
            (Some(_), _) => SettingDefaultSource::EngineSpec,
        };
        let pool = row.catalog == SettingsCatalog::Pool;
        Self {
            source: row.catalog.source().into(),
            namespace: row.catalog.namespace().into(),
            scope: row.catalog.scope(),
            nature: row.nature.into(),
            unit: if pool { settings::mssql_pool_setting_unit(&row.name).map(str::to_owned) } else { None },
            native_source: pool.then(|| row.catalog.namespace().to_owned()),
            name: row.name,
            value: row.value,
            value_in_use: row.value_in_use,
            value_for_secondary: row.value_for_secondary,
            native_context: None,
            pending_restart: None,
            native_is_default: row.native_is_default,
            default_value,
            default_source,
        }
    }
}

/// Retained rows use the same configured or effective value as the live catalog.
pub fn project_observation(row: &SettingObservation) -> Option<Setting> {
    SettingsCatalog::recorded(row)?.application(
        &row.name,
        row.value.as_deref(),
        row.value_in_use.as_deref(),
        row.default_value.as_deref(),
    )
}

impl SettingRow {
    pub fn new(catalog: SettingsCatalog, name: String, nature: OptionNature, value: Option<String>) -> Self {
        Self {
            catalog,
            name,
            nature,
            value,
            value_in_use: None,
            value_for_secondary: None,
            native_is_default: None,
            engine_default: None,
        }
    }

    pub fn is_valid(&self) -> bool {
        valid_evidence_key(&self.name)
            && [&self.value, &self.value_in_use, &self.value_for_secondary, &self.engine_default]
                .into_iter()
                .flatten()
                .all(|value| value.len() <= MAX_NATIVE_SETTING_VALUE_BYTES)
    }

    pub fn default_value(&self) -> Option<&str> {
        if self.native_is_default == Some(true) { self.value.as_deref() } else { self.engine_default.as_deref() }
    }

    pub fn application(&self) -> Option<Setting> {
        self.catalog.application(&self.name, self.value.as_deref(), self.value_in_use.as_deref(), self.default_value())
    }
}

pub(crate) fn read_committed_snapshot(settings: &[Setting]) -> Option<bool> {
    SettingsCatalog::Database.switch(settings, "is_read_committed_snapshot_on")
}

/// A database-scoped read can return new settings on a newer server. Publish
/// only declared measurement keys, never a server-supplied key or endpoint.
pub fn recognizes_public_setting(scope: &str, name: &str) -> bool {
    if scope != "database" {
        return false;
    }
    if let Some(field) = name.strip_prefix(QUERY_STORE_PREFIX) {
        return crate::query_store::options::fields().any(|(key, _)| key == field);
    }
    name == culprit_model::catalog::REPLICA_SETTING || DATABASE_FIELDS.contains(&name) || SCOPED_FIELDS.contains(&name)
}

const DATABASE_FIELDS: &[&str] = &[
    "compatibility_level",
    "is_read_committed_snapshot_on",
    "snapshot_isolation_state_desc",
    "is_auto_shrink_on",
    "is_broker_enabled",
    "is_in_standby",
    "delayed_durability_desc",
    "containment_desc",
    "is_encrypted",
    "is_ledger_on",
    "is_change_feed_enabled",
    "is_published",
    "is_subscribed",
    "is_merge_published",
    "is_distributor",
    "is_accelerated_database_recovery_on",
    "is_auto_create_stats_on",
    "is_auto_update_stats_on",
    "is_auto_update_stats_async_on",
    "is_parameterization_forced",
    "is_query_store_on",
    "page_verify_option_desc",
    "recovery_model_desc",
    "target_recovery_time_in_seconds",
];

const SCOPED_FIELDS: &[&str] = &[
    "MAXDOP",
    "LEGACY_CARDINALITY_ESTIMATION",
    "PARAMETER_SNIFFING",
    "QUERY_OPTIMIZER_HOTFIXES",
    "IDENTITY_CACHE",
    "INTERLEAVED_EXECUTION_TVF",
    "BATCH_MODE_MEMORY_GRANT_FEEDBACK",
    "BATCH_MODE_ADAPTIVE_JOINS",
    "TSQL_SCALAR_UDF_INLINING",
    "ELEVATE_ONLINE",
    "ELEVATE_RESUMABLE",
    "OPTIMIZE_FOR_AD_HOC_WORKLOADS",
    "XTP_PROCEDURE_EXECUTION_STATISTICS",
    "XTP_QUERY_EXECUTION_STATISTICS",
    "ROW_MODE_MEMORY_GRANT_FEEDBACK",
    "ISOLATE_SECURITY_POLICY_CARDINALITY",
    "BATCH_MODE_ON_ROWSTORE",
    "DEFERRED_COMPILATION_TV",
    "ACCELERATED_PLAN_FORCING",
    "GLOBAL_TEMPORARY_TABLE_AUTO_DROP",
    "LIGHTWEIGHT_QUERY_PROFILING",
    "VERBOSE_TRUNCATION_WARNINGS",
    "LAST_QUERY_PLAN_STATS",
    "PAUSED_RESUMABLE_INDEX_ABORT_DURATION_MINUTES",
    "DW_COMPATIBILITY_LEVEL",
    "EXEC_QUERY_STATS_FOR_SCALAR_FUNCTIONS",
    "PARAMETER_SENSITIVE_PLAN_OPTIMIZATION",
    "ASYNC_STATS_UPDATE_WAIT_AT_LOW_PRIORITY",
    "CE_FEEDBACK",
    "MEMORY_GRANT_FEEDBACK_PERSISTENCE",
    "MEMORY_GRANT_FEEDBACK_PERCENTILE_GRANT",
    "OPTIMIZED_PLAN_FORCING",
    "DOP_FEEDBACK",
    "FORCE_SHOWPLAN_RUNTIME_PARAMETER_COLLECTION",
];

pub const SETTINGS_CAPTURE_SOURCE: &str = "settings-state";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalSettingsFormat {
    Server,
    ManagedInstance,
}

impl LocalSettingsFormat {
    /// The saved major is a canonical integer. SQL Server supports 2016 through
    /// 2025 in this format. Managed Instance also reports major version 12.
    pub fn normalize_version(self, raw: &str) -> Option<String> {
        const SERVER: std::ops::RangeInclusive<u32> = 13..=17;
        const MANAGED_INSTANCE: std::ops::RangeInclusive<u32> = 12..=17;
        let supported = match self {
            Self::Server => SERVER,
            Self::ManagedInstance => MANAGED_INSTANCE,
        };
        let major = raw.parse::<u32>().ok()?;
        (supported.contains(&major) && major.to_string() == raw).then(|| format!("{major}.0"))
    }

    pub fn deployment(self) -> Option<crate::platform::Deployment> {
        match self {
            Self::ManagedInstance => Some(crate::platform::Deployment::ManagedInstance),
            Self::Server => None,
        }
    }
}

/// Native metadata when an approved reader bound this qualified local acquisition.
pub struct LocalSettingsVersion {
    pub managed_instance: bool,
    pub major: u32,
}

impl LocalSettingsVersion {
    pub fn format(&self) -> LocalSettingsFormat {
        if self.managed_instance { LocalSettingsFormat::ManagedInstance } else { LocalSettingsFormat::Server }
    }

    pub fn version_string(&self) -> String {
        self.major.to_string()
    }
}

pub struct SettingsFrame {
    pub context: culprit_protocol::NativeReadContext,
    pub version: Option<LocalSettingsVersion>,
    pub coverage: Vec<culprit_model::StateSourceCoverage>,
    pub values: Vec<SettingRow>,
}

use culprit_protocol::CollectionBudget;
// Profile1 + original/final local authority3+3 + clocks2 + four admissions4/catalog batches4 + owned setup1.
pub const MAX_QUERIES: u32 = 18;
pub const MAX_ROWS: u32 = 512;
const PAGE_ROWS: u32 = 64;
const PAGE_BYTES: u32 = 64 * 1024;
const TOTAL_BYTES: u32 = 256 * 1024;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_queries: requested.max_queries.min(MAX_QUERIES),
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_ROWS),
        page_rows: requested.page_rows.min(PAGE_ROWS),
        page_bytes: requested.page_bytes.min(PAGE_BYTES),
        total_bytes: requested.total_bytes.min(TOTAL_BYTES),
        max_pages: requested.max_pages.min(MAX_ROWS),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(15_000),
        ..requested.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_settings_use_canonical_server_majors_and_only_proven_deployments() {
        let server = LocalSettingsFormat::Server;
        let managed = LocalSettingsFormat::ManagedInstance;
        assert_eq!(managed.normalize_version("12").as_deref(), Some("12.0"));
        assert!(server.normalize_version("12").is_none());
        for format in [server, managed] {
            for major in [13, 17] {
                assert_eq!(format.normalize_version(&major.to_string()), Some(format!("{major}.0")));
            }
            for raw in ["", "11", "18", "013", "+13", "13.0", "16 ", "１２"] {
                assert!(format.normalize_version(raw).is_none());
            }
        }
        assert!(server.deployment().is_none());
        let deployment = managed.deployment().unwrap();
        assert_eq!(deployment.hosted_product(), Some("Azure SQL Managed Instance"));
        assert_eq!(deployment.display_platform(), Some(culprit_model::Platform::AzureSqlManagedInstance));
    }

    #[test]
    fn local_settings_version_selects_format_and_formats_major_version() {
        let server = LocalSettingsVersion { managed_instance: false, major: 16 };
        assert_eq!(server.format(), LocalSettingsFormat::Server);
        assert_eq!(server.version_string(), "16");

        let managed_instance = LocalSettingsVersion { managed_instance: true, major: 12 };
        assert_eq!(managed_instance.format(), LocalSettingsFormat::ManagedInstance);
        assert_eq!(managed_instance.version_string(), "12");
    }
}
