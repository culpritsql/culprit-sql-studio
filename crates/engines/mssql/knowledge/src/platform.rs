//! One source-native deployment interpretation for resource percentages and virtual-file accounting.
//! Edition is a native DATABASEPROPERTYEX value, never a configured tier or localized server label.
use crate::row::{NativeRow, optional_integer, optional_text};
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
            Some(2 | 3 | 4 | ENGINE_EDITION_MANAGED_INSTANCE) => true,
            Some(ENGINE_EDITION_AZURE_SQL_DATABASE) if !self.hyperscale() => matches!(
                self.database_edition.as_deref(),
                Some("Basic" | "Standard" | "Premium" | "General Purpose" | "Business Critical")
            ),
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

use crate::SqlServerVersion;

pub const INSTANCE_RESOURCE_EDITIONS: &[i64] = &[2, 3, 4, 8];
pub const ENGINE_EDITION_AZURE_SQL_DATABASE: i64 = 5;
pub const ENGINE_EDITION_MANAGED_INSTANCE: i64 = 8;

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
            6 | 11 => Self::AzureSynapse,
            _ if rds => Self::Rds,
            4 => Self::Express,
            1..=3 if version_banner.is_some_and(|banner| banner.contains(" on Linux")) => Self::Linux,
            1..=3 => Self::Boxed,
            _ => Self::Unknown,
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
    pub version: SqlServerVersion,
    pub database_writable: Option<bool>,
}

impl PlatformCapabilities {
    pub fn from_probe(row: &NativeRow, product_version: &str) -> Result<Self> {
        let major = row
            .str("major")
            .as_deref()
            .or_else(|| product_version.split_once('.').map(|(major, _)| major))
            .and_then(|major| major.parse().ok())
            .unwrap_or_default();
        let edition = optional_integer(row, "engine_edition")?.unwrap_or_default();
        let tier = optional_probe_text(row, "database_edition");
        let banner = optional_probe_text(row, "version_banner");
        let rds = crate::row::boolean(row, "rds")?;
        let database_writable = crate::row::database_writable(row)?;
        Ok(Self {
            deployment: Deployment::from_observation(edition, banner.as_deref(), rds, tier.as_deref()),
            version: SqlServerVersion { edition: edition.try_into().map_err(|_| crate::row::invalid_data())?, major },
            database_writable,
        })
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

/// Missing or non-boxed version evidence leaves catalog probing available.
pub const fn query_store_catalog_possible(edition: i64, major: u32) -> bool {
    !(matches!(edition, 1..=4) && matches!(major, 1..=12))
}

pub const fn supports_current_type_schema(edition: i64, major: u32) -> bool {
    major >= 13 || matches!(edition, ENGINE_EDITION_AZURE_SQL_DATABASE | ENGINE_EDITION_MANAGED_INSTANCE)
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
    fn read_only_without_replica_evidence_is_not_a_readable_secondary() {
        let row = NativeRow::of(&[
            ("engine_edition", Val::Int(3)),
            ("rds", Val::Bool(false)),
            ("updateability", Val::Text("READ_ONLY".into())),
        ]);
        let caps = PlatformCapabilities::from_probe(&row, "16.0").unwrap();
        assert_eq!(caps.version.major, 16);
        assert_eq!(caps.database_role(None), ObservedDatabaseRole::Unknown);
        assert_eq!(caps.database_role(Some(true)), ObservedDatabaseRole::ReadableSecondary);
        assert_eq!(
            PlatformCapabilities { database_writable: Some(true), ..caps }.database_role(Some(false)),
            ObservedDatabaseRole::WritablePrimary
        );
    }
}
