use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A managed service a database runs on. A server you run yourself has none.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
