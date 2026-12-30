//! One source-native deployment interpretation for resource percentages and virtual-file accounting.
//! Edition is a native DATABASEPROPERTYEX value, never a configured tier or localized server label.
use crate::row::{NativeRow, integer, invalid_data, optional_integer, optional_text};
use culprit_model::{Result, resources::DataIoAccounting};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeDeployment {
    engine_edition: Option<i64>,
    database_edition: Option<String>,
    replica_id: Option<String>,
}
impl NativeDeployment {
    pub fn decode(row: &NativeRow) -> Result<Self> {
        Ok(Self {
            engine_edition: optional_integer(row, "engine_edition")?,
            database_edition: optional_text(row, "database_edition")?,
            replica_id: crate::replica::id(row, "replica_id")?,
        })
    }

    pub fn hyperscale(&self) -> bool {
        // ReplicaID is documented as Hyperscale-only; NULL can also mean unavailable/not started. Neither NULL
        // nor an unknown Edition proves conventional storage. https://learn.microsoft.com/sql/t-sql/functions/databasepropertyex-transact-sql
        self.engine_edition == Some(ENGINE_EDITION_AZURE_SQL_DATABASE)
            && (self.database_edition.as_deref() == Some("Hyperscale") || self.replica_id.is_some())
    }

    pub fn conventional(&self) -> bool {
        match self.engine_edition {
            Some(edition) if INSTANCE_RESOURCE_EDITIONS.contains(&edition) => true,
            Some(ENGINE_EDITION_AZURE_SQL_DATABASE) if !self.hyperscale() => {
                self.database_edition.as_deref().is_some_and(tier_without_replica_id)
            }
            _ => false,
        }
    }

    pub fn data_io_accounting(&self) -> DataIoAccounting {
        if self.hyperscale() {
            DataIoAccounting::ComputeLocalSsd
        } else if self.conventional() {
            DataIoAccounting::DataFiles
        } else {
            DataIoAccounting::Unknown
        }
    }

    pub fn replica_id(&self) -> Option<&str> {
        self.replica_id.as_deref()
    }
}

/// The service tiers of Azure SQL Database for which Microsoft documents that ReplicaID is NULL. The documentation
/// writes two of them with a space, and the service without.
pub fn tier_without_replica_id(edition: &str) -> bool {
    matches!(
        edition,
        "Basic"
            | "Standard"
            | "Premium"
            | "General Purpose"
            | "GeneralPurpose"
            | "Business Critical"
            | "BusinessCritical"
    )
}

use crate::SqlServerVersion;
use std::num::NonZeroU32;

pub const ENGINE_EDITION_PERSONAL: i64 = 1;
pub const ENGINE_EDITION_STANDARD: i64 = 2;
pub const ENGINE_EDITION_ENTERPRISE: i64 = 3;
pub const ENGINE_EDITION_EXPRESS: i64 = 4;
pub const ENGINE_EDITION_AZURE_SQL_DATABASE: i64 = 5;
pub const ENGINE_EDITION_SYNAPSE: i64 = 6;
pub const ENGINE_EDITION_MANAGED_INSTANCE: i64 = 8;
pub const ENGINE_EDITION_SERVERLESS_SYNAPSE: i64 = 11;

pub const BOXED_EDITIONS: &[i64] = &[ENGINE_EDITION_STANDARD, ENGINE_EDITION_ENTERPRISE, ENGINE_EDITION_EXPRESS];
pub const INSTANCE_RESOURCE_EDITIONS: &[i64] =
    &[ENGINE_EDITION_STANDARD, ENGINE_EDITION_ENTERPRISE, ENGINE_EDITION_EXPRESS, ENGINE_EDITION_MANAGED_INSTANCE];
pub const CATALOG_EDITIONS: &[i64] = &[
    ENGINE_EDITION_STANDARD,
    ENGINE_EDITION_ENTERPRISE,
    ENGINE_EDITION_EXPRESS,
    ENGINE_EDITION_AZURE_SQL_DATABASE,
    ENGINE_EDITION_MANAGED_INSTANCE,
];

/// The live probe requires an observed positive edition. Unknown positive codes keep their identity
/// and are never admitted by a read that requires a qualified edition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineEdition(NonZeroU32);

impl EngineEdition {
    pub const fn supports_agent(self) -> bool {
        matches!(self.code(), ENGINE_EDITION_STANDARD | ENGINE_EDITION_ENTERPRISE | ENGINE_EDITION_MANAGED_INSTANCE)
    }

    pub const fn agent_not_applicable(self) -> bool {
        self.is_express() || self.is_azure_database()
    }

    pub const fn is_express(self) -> bool {
        self.code() == ENGINE_EDITION_EXPRESS
    }

    pub const fn is_managed_instance(self) -> bool {
        self.code() == ENGINE_EDITION_MANAGED_INSTANCE
    }

    pub const fn supports_catalog(self) -> bool {
        self.supports_instance() || self.is_azure_database()
    }

    pub const fn supports_current_type_schema(self, major: Option<u32>) -> bool {
        match major {
            Some(0) => false,
            Some(13..) => self.supports_catalog(),
            _ => self.is_managed(),
        }
    }

    pub fn from_native(value: i64) -> Result<Self> {
        NonZeroU32::new(crate::row::narrow(value)?).map(Self).ok_or_else(invalid_data)
    }

    pub const fn code(self) -> i64 {
        self.0.get() as i64
    }

    pub const fn is_azure_database(self) -> bool {
        self.code() == ENGINE_EDITION_AZURE_SQL_DATABASE
    }

    pub const fn is_managed(self) -> bool {
        matches!(self.code(), ENGINE_EDITION_AZURE_SQL_DATABASE | ENGINE_EDITION_MANAGED_INSTANCE)
    }

    pub const fn is_boxed(self) -> bool {
        matches!(self.code(), ENGINE_EDITION_STANDARD | ENGINE_EDITION_ENTERPRISE | ENGINE_EDITION_EXPRESS)
    }

    pub const fn supports_instance(self) -> bool {
        self.is_boxed() || self.is_managed_instance()
    }
}

impl SqlServerVersion {
    pub fn from_native(edition: i64, major: u32) -> Result<Self> {
        Ok(Self {
            edition: EngineEdition::from_native(edition)?.0,
            major: NonZeroU32::new(major).ok_or_else(invalid_data)?,
        })
    }

    pub const fn engine_edition(self) -> EngineEdition {
        EngineEdition(self.edition)
    }

    pub const fn is_azure_database(self) -> bool {
        self.engine_edition().is_azure_database()
    }

    pub const fn is_local_instance(self) -> bool {
        self.engine_edition().supports_instance() && self.major.get() >= 11
    }

    pub const fn supports_catalog(self) -> bool {
        self.engine_edition().supports_catalog() && self.major.get() >= 11
    }

    pub const fn is_boxed_since(self, minimum_major: u32) -> bool {
        self.engine_edition().is_boxed() && self.major.get() >= minimum_major
    }

    pub const fn supports_database_performance_counters(self) -> bool {
        self.is_boxed_since(16)
    }

    /// Whether a server has what came with this version of SQL Server. A managed instance always calls itself version 12, so
    /// it counts as one that has it. Whoever asks this has to know from Microsoft's pages that it does.
    const fn is_instance_since(self, minimum_major: u32) -> bool {
        self.engine_edition().is_managed_instance() || self.is_boxed_since(minimum_major)
    }

    /// Whether `system_health` keeps its events in files that a query can read.
    pub const fn supports_system_health(self) -> bool {
        self.is_instance_since(14)
    }

    pub const fn supports_table_memory(self) -> bool {
        self.is_azure_database() || self.is_instance_since(16)
    }

    pub const fn supports_worker_starvation(self) -> bool {
        self.is_azure_database() || self.is_instance_since(13)
    }

    /// What a request has done, and the profile of its running plan. A managed instance has all of these views and columns,
    /// and wants `VIEW SERVER STATE` for them:
    /// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-requests-transact-sql
    /// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-query-stats-transact-sql
    /// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-query-profiles-transact-sql
    /// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-workers-transact-sql
    pub const fn supports_current_request_work(self) -> bool {
        self.is_azure_database() && self.major.get() >= 12 || self.is_instance_since(16)
    }

    /// A managed instance wants `VIEW SERVER STATE` for it:
    /// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-db-task-space-usage-transact-sql
    pub const fn supports_task_space(self) -> bool {
        self.is_azure_database() && self.major.get() >= 11 || self.is_instance_since(16)
    }

    /// The page names a managed instance, but not the right that it wants. On the other pages that is `VIEW SERVER STATE`:
    /// https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-exec-query-optimizer-memory-gateways
    pub const fn supports_optimizer_gateways(self) -> bool {
        self.is_azure_database() || self.is_instance_since(13)
    }

    /// The census shows who waits for whom. This read adds the text and the output of those sessions.
    pub const fn supports_blocking(self) -> bool {
        self.supports_builtin_census() || self.is_boxed_since(16)
    }

    /// The product and its release, as a person knows them.
    pub fn product(self) -> String {
        let major = self.major.get();
        let release = match (self.engine_edition(), major) {
            (edition, 12..=17) if edition.is_azure_database() => return "Azure SQL Database".into(),
            (edition, 12..=17) if edition.is_managed_instance() => return "Azure SQL Managed Instance".into(),
            (edition, _) if edition.is_azure_database() => return format!("Azure SQL Database {major}"),
            (edition, _) if edition.is_managed_instance() => return format!("Azure SQL Managed Instance {major}"),
            (edition, _) if !edition.is_boxed() => return format!("SQL Server edition {}", edition.code()),
            (_, 11) => 2012,
            (_, 12) => 2014,
            (_, 13) => 2016,
            (_, 14) => 2017,
            (_, 15) => 2019,
            (_, 16) => 2022,
            (_, 17) => 2025,
            (_, other) => other,
        };
        format!("SQL Server {release}")
    }

    /// The built-in profile reflects versions qualified against a live server.
    pub const fn supports_builtin_census(self) -> bool {
        self.engine_edition().is_boxed() && self.major.get() == 16
            || self.engine_edition().is_managed() && matches!(self.major.get(), 12..=17)
    }
}

/// What [`SqlServerVersion::supports_builtin_census`] accepts, for whoever reads why another release was refused.
pub const APPROVED_RELEASES: &[&str] = &["SQL Server 2022", "Azure SQL Database", "Azure SQL Managed Instance"];

/// What [`SqlServerVersion::supports_blocking`] accepts, for whoever reads why another release was refused.
pub const BLOCKING_RELEASES: &[&str] =
    &["SQL Server 2022", "SQL Server 2025", "Azure SQL Database", "Azure SQL Managed Instance"];

/// The list of schema locks and local recovery were read on this server only.
pub const fn qualified_enterprise_2022(edition: i64, major: u32) -> bool {
    edition == ENGINE_EDITION_ENTERPRISE && major == 16
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deployment {
    Boxed,
    Linux,
    Rds,
    ManagedInstance,
    AzureSqlDatabase,
    AzureHyperscale,
    AzureSynapse,
    Express,
    Unknown,
}

impl Deployment {
    pub fn from_observation(
        edition: i64,
        version_banner: Option<&str>,
        rds: bool,
        database_edition: Option<&str>,
    ) -> Self {
        match edition {
            ENGINE_EDITION_AZURE_SQL_DATABASE if database_edition == Some("Hyperscale") => Self::AzureHyperscale,
            ENGINE_EDITION_AZURE_SQL_DATABASE => Self::AzureSqlDatabase,
            ENGINE_EDITION_MANAGED_INSTANCE => Self::ManagedInstance,
            ENGINE_EDITION_SYNAPSE | ENGINE_EDITION_SERVERLESS_SYNAPSE => Self::AzureSynapse,
            _ if rds => Self::Rds,
            ENGINE_EDITION_EXPRESS => Self::Express,
            ENGINE_EDITION_PERSONAL..=ENGINE_EDITION_ENTERPRISE
                if version_banner.is_some_and(|banner| banner.contains(" on Linux")) =>
            {
                Self::Linux
            }
            ENGINE_EDITION_PERSONAL..=ENGINE_EDITION_ENTERPRISE => Self::Boxed,
            _ => Self::Unknown,
        }
    }

    /// Hosted products use their deployment name across live and saved reads.
    pub const fn hosted_product(self) -> Option<&'static str> {
        match self {
            Self::AzureSqlDatabase | Self::AzureHyperscale => Some("Azure SQL Database"),
            Self::ManagedInstance => Some("Azure SQL Managed Instance"),
            _ => None,
        }
    }

    pub const fn display_platform(self) -> Option<culprit_model::Platform> {
        match self {
            Self::AzureSqlDatabase | Self::AzureHyperscale => Some(culprit_model::Platform::AzureSqlDatabase),
            Self::ManagedInstance => Some(culprit_model::Platform::AzureSqlManagedInstance),
            Self::Rds => Some(culprit_model::Platform::AmazonRds),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlatformCapabilities {
    pub deployment: Deployment,
    pub edition: EngineEdition,
    pub major: Option<u32>,
    pub database_writable: Option<bool>,
    /// Only a database of Azure SQL Database has one. `None` there means that the server didn't say.
    pub objective: Option<ServiceObjective>,
}

/// What a database of Azure SQL Database runs on, as far as it decides who may see the state of its server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceObjective {
    ElasticPool,
    Basic,
    S0,
    S1,
    /// Every other one. There the database has its server's resources for itself.
    Single,
}

impl ServiceObjective {
    fn from_native(name: &str) -> Option<Self> {
        match name {
            // `master` belongs to no objective that a person chose.
            "" | "System" => None,
            "ElasticPool" => Some(Self::ElasticPool),
            "Basic" => Some(Self::Basic),
            "S0" => Some(Self::S0),
            "S1" => Some(Self::S1),
            _ => Some(Self::Single),
        }
    }
}

impl PlatformCapabilities {
    pub fn from_probe(row: &NativeRow, product_version: &str) -> Result<Self> {
        let observed_major = match row.get("major") {
            Some(crate::row::Val::Text(major)) => Some(major.as_str()),
            Some(crate::row::Val::Null) | None => None,
            _ => return Err(invalid_data()),
        };
        let major = observed_major
            .filter(|value| !value.is_empty())
            .or_else(|| product_version.split_once('.').map(|(major, _)| major))
            .map(|major| major.parse::<NonZeroU32>().map(NonZeroU32::get).map_err(|_| invalid_data()))
            .transpose()?;
        let edition = EngineEdition::from_native(integer(row, "engine_edition")?)?;
        let tier = optional_probe_text(row, "database_edition");
        let banner = optional_probe_text(row, "version_banner");
        let rds = crate::row::boolean(row, "rds")?;
        let database_writable = crate::row::database_writable(row)?;
        Ok(Self {
            deployment: Deployment::from_observation(edition.code(), banner.as_deref(), rds, tier.as_deref()),
            edition,
            major,
            database_writable,
            objective: optional_probe_text(row, "service_objective")
                .and_then(|name| ServiceObjective::from_native(&name)),
        })
    }

    /// Archived records require both components. A missing product version is never written as zero.
    pub fn version(self) -> Option<SqlServerVersion> {
        Some(SqlServerVersion { edition: self.edition.0, major: NonZeroU32::new(self.major?)? })
    }

    pub fn supports_instance(self) -> bool {
        self.version().is_some_and(SqlServerVersion::is_local_instance)
    }

    /// Missing or non-boxed version evidence leaves catalog probing available.
    pub fn query_store_catalog_possible(self) -> bool {
        let traditional = self.edition.is_boxed() || self.edition.code() == ENGINE_EDITION_PERSONAL;
        !(traditional && self.major.is_some_and(|major| major < 13))
    }

    pub fn supports_current_type_schema(self) -> bool {
        self.edition.supports_current_type_schema(self.major)
    }

    /// Read-only is not by itself proof that this connection is on a readable replica.
    pub fn database_role(self, native_secondary: Option<bool>) -> ObservedDatabaseRole {
        database_role(self.database_writable, native_secondary)
    }
}

fn optional_probe_text(row: &NativeRow, name: &str) -> Option<String> {
    row.str(name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservedDatabaseRole {
    WritablePrimary,
    ReadableSecondary,
    Unknown,
}

pub fn database_role(database_writable: Option<bool>, native_secondary: Option<bool>) -> ObservedDatabaseRole {
    match (database_writable, native_secondary) {
        (Some(true), None | Some(false)) => ObservedDatabaseRole::WritablePrimary,
        (Some(false), Some(true)) => ObservedDatabaseRole::ReadableSecondary,
        _ => ObservedDatabaseRole::Unknown,
    }
}

pub fn supports_current_type_schema(edition: i64, major: u32) -> bool {
    EngineEdition::from_native(edition).is_ok_and(|edition| edition.supports_current_type_schema(Some(major)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Val;

    #[test]
    fn classifies_native_platform_evidence_with_managed_editions_first() {
        for (edition, banner, rds, tier, expected) in [
            (3, None, false, None, Deployment::Boxed),
            (3, Some("SQL Server on Linux"), false, None, Deployment::Linux),
            (3, None, true, None, Deployment::Rds),
            (8, None, true, None, Deployment::ManagedInstance),
            (5, None, false, None, Deployment::AzureSqlDatabase),
            (5, None, false, Some("Hyperscale"), Deployment::AzureHyperscale),
            (6, None, false, None, Deployment::AzureSynapse),
            (11, None, false, None, Deployment::AzureSynapse),
            (4, None, false, None, Deployment::Express),
            (0, None, false, None, Deployment::Unknown),
        ] {
            assert_eq!(Deployment::from_observation(edition, banner, rds, tier), expected);
        }
    }

    #[test]
    fn version_admission_native_and_retained_values_require_both_positive_components() {
        for (edition, major) in [(0, 16), (3, 0), (5, 0), (8, 0)] {
            let encoded = serde_json::json!({ "edition": edition, "major": major });
            assert!(serde_json::from_value::<SqlServerVersion>(encoded.clone()).is_err(), "{encoded}");
            assert!(SqlServerVersion::from_native(edition, major).is_err(), "{encoded}");
        }
        let extra = serde_json::json!({ "edition": 3, "major": 16, "other": 1 });
        assert!(serde_json::from_value::<SqlServerVersion>(extra).is_err());
        let unknown = SqlServerVersion::from_native(73, 16).unwrap();
        let encoded = serde_json::json!({ "edition": 73, "major": 16 });
        assert_eq!(serde_json::to_value(unknown).unwrap(), encoded);
        assert_eq!(serde_json::from_value::<SqlServerVersion>(encoded).unwrap(), unknown);
        assert!(!unknown.supports_catalog());
    }

    #[test]
    fn version_admission_current_schema_needs_a_qualified_platform() {
        for (edition, major, allowed) in [
            (0, 16, false),
            (1, 16, false),
            (2, 12, false),
            (2, 13, true),
            (3, 16, true),
            (4, 17, true),
            (5, 0, false),
            (5, 12, true),
            (6, 16, false),
            (8, 0, false),
            (8, 12, true),
            (11, 16, false),
            (73, 16, false),
        ] {
            assert_eq!(supports_current_type_schema(edition, major), allowed, "{edition}/{major}");
        }
        for edition in [ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE] {
            assert!(EngineEdition::from_native(edition).unwrap().supports_current_type_schema(None));
        }
    }

    #[test]
    fn missing_engine_edition_cannot_create_a_platform_or_enable_catalog_reads() {
        let row = NativeRow::of(&[
            ("engine_edition", Val::Null),
            ("major", Val::Text("16".into())),
            ("rds", Val::Bool(false)),
            ("updateability", Val::Text("READ_WRITE".into())),
        ]);
        assert!(
            PlatformCapabilities::from_probe(&row, "16.0").is_err(),
            "a null edition cannot be replaced with a synthetic zero"
        );
    }

    #[test]
    fn unknown_edition_and_absent_major_are_retained_without_claiming_an_instance() {
        let row = NativeRow::of(&[
            ("engine_edition", Val::Int(73)),
            ("rds", Val::Bool(false)),
            ("updateability", Val::Text("READ_WRITE".into())),
        ]);
        let platform = PlatformCapabilities::from_probe(&row, "").unwrap();
        assert_eq!(platform.edition.code(), 73);
        assert_eq!(platform.deployment, Deployment::Unknown);
        assert_eq!(platform.version(), None);
        assert!(!platform.supports_instance());
        assert!(!platform.supports_current_type_schema());
    }

    #[test]
    fn native_and_archived_capabilities_keep_the_same_qualified_boundaries() {
        for (edition, major, catalog, census, table_memory, task_space, work, workers, gateways) in [
            (3, 10, false, false, false, false, false, false, false),
            (3, 11, true, false, false, false, false, false, false),
            (3, 12, true, false, false, false, false, false, false),
            (3, 13, true, false, false, false, false, true, true),
            (3, 16, true, true, true, true, true, true, true),
            (4, 17, true, false, true, true, true, true, true),
            (5, 11, true, false, true, true, false, true, true),
            (5, 12, true, true, true, true, true, true, true),
            (8, 12, true, true, true, true, true, true, true),
            (8, 15, true, true, true, true, true, true, true),
            (8, 16, true, true, true, true, true, true, true),
            (8, 18, true, false, true, true, true, true, true),
            (6, 16, false, false, false, false, false, false, false),
            (73, 16, false, false, false, false, false, false, false),
        ] {
            let version = SqlServerVersion::from_native(edition, major).unwrap();
            assert_eq!(version.supports_catalog(), catalog, "{version:?}");
            assert_eq!(version.supports_builtin_census(), census, "{version:?}");
            assert_eq!(version.supports_table_memory(), table_memory, "{version:?}");
            assert_eq!(version.supports_task_space(), task_space, "{version:?}");
            assert_eq!(version.supports_current_request_work(), work, "{version:?}");
            assert_eq!(version.supports_worker_starvation(), workers, "{version:?}");
            assert_eq!(version.supports_optimizer_gateways(), gateways, "{version:?}");
            assert_eq!(version.is_local_instance(), crate::instance::supports_profile(edition, major));
            assert_eq!(version.engine_edition().supports_catalog(), CATALOG_EDITIONS.contains(&edition));
        }

        assert!(SqlServerVersion::from_native(0, 16).is_err());
    }

    #[test]
    fn read_only_without_replica_evidence_is_not_a_readable_secondary() {
        let row = NativeRow::of(&[
            ("engine_edition", Val::Int(3)),
            ("rds", Val::Bool(false)),
            ("updateability", Val::Text("READ_ONLY".into())),
        ]);
        let caps = PlatformCapabilities::from_probe(&row, "16.0").unwrap();
        assert_eq!(caps.major, Some(16));
        assert_eq!(caps.database_role(None), ObservedDatabaseRole::Unknown);
        assert_eq!(caps.database_role(Some(true)), ObservedDatabaseRole::ReadableSecondary);
        assert_eq!(
            PlatformCapabilities { database_writable: Some(true), ..caps }.database_role(Some(false)),
            ObservedDatabaseRole::WritablePrimary
        );
    }
    #[test]
    fn a_release_is_named_as_a_person_knows_it() {
        for (edition, major, name) in [
            (2, 11, "SQL Server 2012"),
            (2, 12, "SQL Server 2014"),
            (3, 13, "SQL Server 2016"),
            (3, 14, "SQL Server 2017"),
            (4, 15, "SQL Server 2019"),
            (3, 16, "SQL Server 2022"),
            (3, 17, "SQL Server 2025"),
            (3, 18, "SQL Server 18"),
            (5, 12, "Azure SQL Database"),
            (5, 18, "Azure SQL Database 18"),
            (8, 16, "Azure SQL Managed Instance"),
            (8, 18, "Azure SQL Managed Instance 18"),
            (73, 16, "SQL Server edition 73"),
        ] {
            assert_eq!(SqlServerVersion::from_native(edition, major).unwrap().product(), name);
        }
    }

    #[test]
    fn the_approved_releases_are_the_ones_that_the_refusal_names() {
        let versions =
            [2, 3, 4, 5, 6, 8, 11].into_iter().flat_map(|edition| (10..=19).map(move |major| (edition, major)));
        let approved: std::collections::BTreeSet<_> = versions
            .map(|(edition, major)| SqlServerVersion::from_native(edition, major).unwrap())
            .filter(|version| version.supports_builtin_census())
            .map(SqlServerVersion::product)
            .collect();
        assert_eq!(approved, APPROVED_RELEASES.iter().map(|name| (*name).to_owned()).collect());
    }
}
