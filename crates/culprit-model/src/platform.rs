#[cfg(not(culprit_browser_catalog))]
mod settings;

use crate::CloudProvider;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A managed service a database runs on. A server you run yourself has none.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum Platform {
    /// Amazon RDS for PostgreSQL, MySQL, MariaDB or SQL Server.
    AmazonRds,
    /// Amazon Aurora, PostgreSQL- or MySQL-compatible.
    AmazonAurora,
    /// Azure SQL Database: one database (or an elastic pool), without the instance around it.
    AzureSqlDatabase,
    AzureSqlManagedInstance,
    /// Azure Database for PostgreSQL, MySQL or MariaDB.
    AzureDatabase,
    GoogleCloudSql,
    GoogleAlloyDb,
    Neon,
    Supabase,
    /// Tiger Cloud, formerly Timescale Cloud. The TimescaleDB extension also runs on self-managed PostgreSQL.
    TigerData,
    /// MariaDB Cloud (formerly SkySQL).
    MariaDbCloud,
}

/// Every platform, for tests and listings.
pub const PLATFORMS: [Platform; 11] = [
    Platform::AmazonRds,
    Platform::AmazonAurora,
    Platform::AzureSqlDatabase,
    Platform::AzureSqlManagedInstance,
    Platform::AzureDatabase,
    Platform::GoogleCloudSql,
    Platform::GoogleAlloyDb,
    Platform::Neon,
    Platform::Supabase,
    Platform::TigerData,
    Platform::MariaDbCloud,
];

impl Platform {
    pub fn label_in(self, profile: &crate::Profile) -> &'static str {
        match self {
            Platform::AmazonRds => "Amazon RDS",
            Platform::AmazonAurora => "Amazon Aurora",
            Platform::AzureSqlDatabase => "Azure SQL Database",
            Platform::AzureSqlManagedInstance => "Azure SQL Managed Instance",
            Platform::AzureDatabase => profile.azure_database_label(),
            Platform::GoogleCloudSql => "Google Cloud SQL",
            Platform::GoogleAlloyDb => "Google AlloyDB",
            Platform::Neon => "Neon",
            Platform::Supabase => "Supabase",
            Platform::TigerData => "Tiger Data",
            Platform::MariaDbCloud => "MariaDB Cloud",
        }
    }

    /// The cloud whose own monitoring measures the server (CPU, credits, IOPS against limits), when Culprit reads it.
    pub fn metrics(self) -> Option<CloudProvider> {
        match self {
            Platform::AmazonRds | Platform::AmazonAurora => Some(CloudProvider::Aws),
            Platform::AzureSqlDatabase | Platform::AzureSqlManagedInstance | Platform::AzureDatabase => {
                Some(CloudProvider::Azure)
            }
            _ => None,
        }
    }

    /// Azure SQL Database: the database without its instance. Instance-wide views are its pool's or missing, and
    /// server settings are Microsoft's.
    pub fn is_azure_sql_database(self) -> bool {
        self == Platform::AzureSqlDatabase
    }

    /// One of Azure's SQL Server services (a database or a managed instance).
    pub fn is_azure_sql(self) -> bool {
        matches!(self, Platform::AzureSqlDatabase | Platform::AzureSqlManagedInstance)
    }

    /// One of Azure's services, whatever the engine.
    pub fn is_azure(self) -> bool {
        matches!(self, Platform::AzureSqlDatabase | Platform::AzureSqlManagedInstance | Platform::AzureDatabase)
    }
}
