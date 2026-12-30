//! SQL Server's configured, effective and secondary values retain their own origin.
use crate::{query_store::options::OptionNature, read_sources, resources::pool::settings};
use culprit_check_kit::own_settings::OwnSettings;
use culprit_model::{
    MeasurementScope, Platform, SharedResourceKind,
    catalog::{MAX_NATIVE_SETTING_VALUE_BYTES, Setting},
    ids::valid_evidence_key,
    products::ProductDescriptor,
};
use culprit_protocol::{
    NativeReadContext, SourcePartition,
    settings::{SettingDefaultSource, SettingNature, SettingObservation},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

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

    /// The server catalog reports configured and effective values separately. A scoped setting has an effective one only
    /// on a readable replica.
    /// Pool measurements have their own context and cannot act as ordinary settings.
    pub fn application(
        self,
        name: &str,
        configured: Option<&str>,
        effective: Option<&str>,
        default_value: Option<&str>,
    ) -> Option<Setting> {
        let value = match self {
            Self::Server => effective?,
            Self::Scoped => effective.or(configured)?,
            Self::Database | Self::QueryStore | Self::Pool => configured?,
        };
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

pub const SETTINGS_CAPTURE_SOURCE: &str = "settings-state";

#[derive(Serialize, Deserialize, TS, Debug, Clone, Copy, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum MssqlSettingsFormat {
    #[serde(rename = "mssql-settings")]
    Server,
    #[serde(rename = "azure-sql-managed-instance-settings")]
    ManagedInstance,
    #[serde(rename = "azure-sql-database-settings")]
    AzureSqlDatabase,
}

impl MssqlSettingsFormat {
    /// The saved major is a canonical integer. SQL Server supports 2016 through
    /// 2025 in this format. Azure's own products also report major version 12.
    fn normalize_version(self, raw: &str) -> Option<String> {
        const SERVER: std::ops::RangeInclusive<u32> = 13..=17;
        const AZURE: std::ops::RangeInclusive<u32> = 12..=17;
        let supported = match self {
            Self::Server => SERVER,
            Self::ManagedInstance | Self::AzureSqlDatabase => AZURE,
        };
        let major = raw.parse::<u32>().ok()?;
        (supported.contains(&major) && major.to_string() == raw).then(|| format!("{major}.0"))
    }

    fn deployment(self) -> Option<crate::platform::Deployment> {
        match self {
            Self::ManagedInstance => Some(crate::platform::Deployment::ManagedInstance),
            Self::AzureSqlDatabase => Some(crate::platform::Deployment::AzureSqlDatabase),
            Self::Server => None,
        }
    }
}

impl OwnSettings for MssqlSettingsFormat {
    fn project(self, row: &SettingObservation) -> Option<Setting> {
        project_observation(row)
    }

    fn product_version(self, version: &str) -> Option<(&'static str, String)> {
        Some((culprit_mssql_portable::PRIMARY_PRODUCT.id, self.normalize_version(version)?))
    }

    fn product_label(self, product: &ProductDescriptor, version: &str) -> String {
        self.deployment()
            .and_then(|deployment| deployment.hosted_product())
            .map_or_else(|| format!("{} {version}", product.label), str::to_owned)
    }

    fn platform(self) -> Option<Platform> {
        self.deployment()?.display_platform()
    }

    /// Azure SQL Database hides its instances, so its database speaks for itself. A readable copy says which one it is.
    fn partition(self, read: &NativeReadContext) -> Option<&SourcePartition> {
        let is_owned = match self {
            Self::Server | Self::ManagedInstance => read.names_its_instance(),
            Self::AzureSqlDatabase => {
                let member = read.partition.member();
                read.names_only_its_database()
                    || member.is_some_and(|member| member.kind == SharedResourceKind::Node)
                        && crate::operations::is_of_one_database(read)
            }
        };
        is_owned.then_some(&read.partition)
    }

    /// Every row that this format has is one of the server's own settings.
    fn governs(self, _: &SettingObservation, _: Option<bool>) -> Option<bool> {
        Some(true)
    }
}

/// Which product the settings came from. For a local server only an approved reader establishes it.
pub struct LocalSettingsVersion {
    pub format: MssqlSettingsFormat,
    pub major: u32,
}

impl LocalSettingsVersion {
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
        let server = MssqlSettingsFormat::Server;
        let managed = MssqlSettingsFormat::ManagedInstance;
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
    fn settings_say_their_major_version_and_their_product() {
        let server = LocalSettingsVersion { format: MssqlSettingsFormat::Server, major: 16 };
        assert_eq!(server.version_string(), "16");

        let database = LocalSettingsVersion { format: MssqlSettingsFormat::AzureSqlDatabase, major: 12 };
        assert_eq!(database.version_string(), "12");
        assert_eq!(database.format.normalize_version("12").as_deref(), Some("12.0"));
        let deployment = database.format.deployment().unwrap();
        assert_eq!(deployment.hosted_product(), Some("Azure SQL Database"));
        assert_eq!(deployment.display_platform(), Some(culprit_model::Platform::AzureSqlDatabase));
    }

    #[test]
    fn only_a_product_that_hides_its_instances_lets_the_database_own_its_settings() {
        use culprit_model::identity::{DatabaseIdentity, SharedResourceIdentity, SharedResourceKind};
        let read = |incarnation: Option<&str>, partition: SourcePartition| {
            let mut database = DatabaseIdentity::server(crate::ID, "shop", "fixture.invalid", 1433, None);
            database.incarnation = incarnation.map(Into::into);
            NativeReadContext {
                target: database.into(),
                partition,
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                database_writable: Some(true),
            }
        };
        let instance = SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: culprit_model::NativeIdentity::new("host"),
            native: culprit_model::NativeIdentity::new("instance"),
        };
        let epoch = Some(culprit_model::plan::digest(b"recovery"));
        let copy = SharedResourceIdentity { kind: SharedResourceKind::Node, ..instance.clone() };
        let on_a_copy = SourcePartition::InstanceLocal { member: Some(copy), epoch: epoch.clone() };
        let on_a_copy = NativeReadContext { database_writable: Some(false), ..read(Some("logical-guid"), on_a_copy) };
        let on_an_instance = read(None, SourcePartition::InstanceLocal { member: Some(instance), epoch });
        let on_its_own = read(Some("logical-guid"), SourcePartition::Target);
        let formats =
            [MssqlSettingsFormat::Server, MssqlSettingsFormat::ManagedInstance, MssqlSettingsFormat::AzureSqlDatabase];
        for format in formats {
            let hides_them = format == MssqlSettingsFormat::AzureSqlDatabase;
            assert_eq!(format.partition(&on_an_instance).is_some(), !hides_them, "{format:?}");
            assert_eq!(format.partition(&on_its_own).is_some(), hides_them, "{format:?}");
            assert_eq!(format.partition(&on_a_copy).is_some(), hides_them, "{format:?}");
            assert!(format.partition(&read(None, SourcePartition::Target)).is_none(), "nobody knows which database");
        }
    }
}
