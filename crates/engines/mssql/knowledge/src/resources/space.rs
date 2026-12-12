//! SQL Server allocation measurements from database logs, writable filegroups and shared tempdb.
use super::files::{owns_shared_tempdb_log, storage_name, storage_time, valid_counter};
use culprit_model::{FileKind, resources::FileScope};
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub mod allocations;
pub mod read;
pub mod report;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum StoragePopulation {
    DatabaseTransactionLog,
    WritableOnlineDataFilegroups,
    SharedTempdbDataFiles,
    SharedTempdbTransactionLog,
}
impl StoragePopulation {
    pub fn matches(self, kind: FileKind, scope: FileScope) -> bool {
        self.kind_and_scope() == (kind, scope)
    }

    fn kind_and_scope(self) -> (FileKind, FileScope) {
        match self {
            Self::DatabaseTransactionLog => (FileKind::Log, FileScope::Database),
            Self::WritableOnlineDataFilegroups => (FileKind::Data, FileScope::Database),
            Self::SharedTempdbDataFiles => (FileKind::Temp, FileScope::Server),
            Self::SharedTempdbTransactionLog => (FileKind::Log, FileScope::Server),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum SpaceAllocationKind {
    UserObjects,
    InternalObjects,
    VersionStore,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SpaceAllocation {
    pub kind: SpaceAllocationKind,
    pub bytes: Option<String>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct OperationalSpace {
    pub kind: FileKind,
    pub population: StoragePopulation,
    pub observed_at: String,
    pub database: Option<String>,
    pub scope: FileScope,
    pub native_name: Option<String>,
    pub total_bytes: Option<String>,
    pub used_bytes: Option<String>,
    pub limit_bytes: Option<String>,
    pub growth_enabled: Option<bool>,
    pub reuse_wait: Option<String>,
    pub parts: Vec<SpaceAllocation>,
}
impl OperationalSpace {
    pub fn is_valid(&self) -> bool {
        let name = |value: &str| value.len() <= 2048;
        self.population.matches(self.kind, self.scope)
            && storage_time(&self.observed_at)
            && self.database.as_deref().is_none_or(storage_name)
            && self.native_name.as_deref().is_none_or(name)
            && self.reuse_wait.as_deref().is_none_or(name)
            && [&self.total_bytes, &self.used_bytes, &self.limit_bytes]
                .into_iter()
                .all(|value| value.as_deref().is_none_or(valid_counter))
            && self.parts.len() <= 16
            && self.parts.iter().all(|part| part.bytes.as_deref().is_none_or(valid_counter))
            && self
                .parts
                .iter()
                .enumerate()
                .all(|(index, part)| !self.parts[..index].iter().any(|previous| previous.kind == part.kind))
    }

    pub fn matches_sample_source(&self, source: &str) -> bool {
        use crate::pressure_checks::allocation::{FILE_CAPACITY_SOURCE, LOG_CAPACITY_SOURCE, TEMP_CAPACITY_SOURCE};
        // Embedders may issue their own allocation source. A built-in id always denotes
        // its original population, and the instance log needs the declared log source.
        let expected = match self.population {
            StoragePopulation::DatabaseTransactionLog | StoragePopulation::SharedTempdbTransactionLog => {
                LOG_CAPACITY_SOURCE
            }
            StoragePopulation::WritableOnlineDataFilegroups => FILE_CAPACITY_SOURCE,
            StoragePopulation::SharedTempdbDataFiles => TEMP_CAPACITY_SOURCE,
        };
        self.is_valid()
            && (source == expected
                || self.population != StoragePopulation::SharedTempdbTransactionLog && !read::recognizes(source))
    }

    pub fn has_shared_tempdb_log_owner(&self, context: Option<&NativeReadContext>) -> bool {
        context.is_some_and(|context| owns_shared_tempdb_log(context, self.database.is_some(), !self.parts.is_empty()))
    }
}

#[derive(Clone)]
pub struct SpaceReading {
    pub key: String,
    pub space: OperationalSpace,
}

impl SpaceReading {
    pub fn decode(row: &crate::row::NativeRow, population: StoragePopulation) -> culprit_model::Result<Self> {
        use crate::row::{integer, optional_boolean, optional_counter, optional_text, text};
        if population == StoragePopulation::SharedTempdbTransactionLog
            && (integer(row, "database_id")? != 2 || optional_text(row, "database_name")?.is_some())
        {
            return Err(culprit_protocol::CollectionStop::SourceChanged.error());
        }
        let temp_data = population == StoragePopulation::SharedTempdbDataFiles;
        let mut parts = Vec::new();
        if temp_data {
            for (kind, column) in [
                (SpaceAllocationKind::UserObjects, "users"),
                (SpaceAllocationKind::InternalObjects, "internals"),
                (SpaceAllocationKind::VersionStore, "versions"),
            ] {
                parts.push(SpaceAllocation { kind, bytes: optional_counter(row, column)? });
            }
        }
        let observed_at = text(row, "observed_at")?;
        culprit_model::time::canonical_time(&observed_at)?;
        let database = optional_text(row, "database_name")?;
        let key = match population {
            StoragePopulation::DatabaseTransactionLog => "database".into(),
            StoragePopulation::SharedTempdbDataFiles => "shared-tempdb".into(),
            StoragePopulation::SharedTempdbTransactionLog => "shared-tempdb-log".into(),
            StoragePopulation::WritableOnlineDataFilegroups => format!("filegroup:{}", integer(row, "native_id")?),
        };
        let (kind, scope) = population.kind_and_scope();
        let space = OperationalSpace {
            kind,
            scope,
            population,
            observed_at,
            database,
            native_name: row.str("name"),
            total_bytes: optional_counter(row, "total")?,
            used_bytes: optional_counter(row, "used")?,
            limit_bytes: if temp_data { None } else { optional_counter(row, "max_bytes")? },
            growth_enabled: if temp_data { None } else { optional_boolean(row, "can_grow")? },
            reuse_wait: row.str("reuse_wait"),
            parts,
        };
        space.is_valid().then_some(Self { key, space }).ok_or_else(crate::row::invalid_data)
    }
}

/// This database's transaction log, as a space.
pub fn log_name(database: &str) -> String {
    culprit_model::t!("provider.mssql.space.log", database = database)
}

/// One of this database's filegroups, as a space.
pub fn filegroup_name(database: &str, filegroup: &str) -> String {
    culprit_model::t!("provider.mssql.space.filegroup", database = database, filegroup = filegroup)
}

/// tempdb's data files, shared by every database on the instance.
pub fn tempdb_name() -> String {
    culprit_model::t!("provider.mssql.space.tempdb")
}

impl SpaceAllocationKind {
    pub fn label(self) -> String {
        let key = match self {
            Self::UserObjects => culprit_model::key!("provider.mssql.space.user_objects"),
            Self::InternalObjects => culprit_model::key!("provider.mssql.space.internal_objects"),
            Self::VersionStore => culprit_model::key!("provider.mssql.version_store"),
        };
        culprit_model::i18n::t(key, &[])
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProjectedSpacePart {
    pub name: String,
    pub bytes: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProjectedSpace {
    pub key: String,
    pub name: String,
    pub kind: FileKind,
    pub scope: FileScope,
    pub total_bytes: f64,
    pub used_bytes: f64,
    pub parts: Vec<ProjectedSpacePart>,
    pub growth_enabled: Option<bool>,
    pub limit_bytes: Option<f64>,
    pub reuse_wait: Option<String>,
}

impl SpaceReading {
    /// Project a SQL Server space reading into display-named byte totals, omitting rows without required byte totals
    /// or a filegroup name.
    pub fn project(self, database: &str) -> Option<ProjectedSpace> {
        self.space.project(self.key, database)
    }
}

impl OperationalSpace {
    /// Retained and live rows share the native naming, display units, missing values and allocation parts.
    pub fn project(&self, key: String, database: &str) -> Option<ProjectedSpace> {
        let name = match self.kind {
            FileKind::Log => log_name(database),
            FileKind::Temp => tempdb_name(),
            _ => filegroup_name(database, self.native_name.as_deref()?),
        };
        let total_bytes = self.total_bytes.as_deref()?.parse::<u64>().ok()? as f64;
        let used_bytes = self.used_bytes.as_deref()?.parse::<u64>().ok()? as f64;
        let limit_bytes =
            self.limit_bytes.as_deref().and_then(|value| value.parse::<u64>().ok()).map(|value| value as f64);
        let parts = self
            .parts
            .iter()
            .filter_map(|part| {
                part.bytes
                    .as_deref()
                    .and_then(|value| value.parse::<u64>().ok())
                    .map(|bytes| ProjectedSpacePart { name: part.kind.label(), bytes: bytes as f64 })
            })
            .collect();
        Some(ProjectedSpace {
            key,
            name,
            kind: self.kind,
            scope: self.scope,
            total_bytes,
            used_bytes,
            parts,
            growth_enabled: self.growth_enabled,
            limit_bytes,
            reuse_wait: self.reuse_wait.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(
        population: StoragePopulation,
        native_name: Option<&str>,
        total: Option<&str>,
        used: Option<&str>,
    ) -> SpaceReading {
        let (kind, scope) = population.kind_and_scope();
        SpaceReading {
            key: "k".into(),
            space: OperationalSpace {
                kind,
                population,
                observed_at: "2026-01-01T00:00:00Z".into(),
                database: Some("shop".into()),
                scope,
                native_name: native_name.map(str::to_owned),
                total_bytes: total.map(str::to_owned),
                used_bytes: used.map(str::to_owned),
                limit_bytes: Some("4096".into()),
                growth_enabled: Some(true),
                reuse_wait: Some("NOTHING".into()),
                parts: vec![
                    SpaceAllocation { kind: SpaceAllocationKind::UserObjects, bytes: Some("512".into()) },
                    SpaceAllocation { kind: SpaceAllocationKind::VersionStore, bytes: None },
                ],
            },
        }
    }

    #[test]
    fn space_projection_names_log_tempdb_and_filegroups_and_drops_incomplete_rows() {
        let log = reading(StoragePopulation::DatabaseTransactionLog, None, Some("2048"), Some("1024"))
            .project("shop")
            .unwrap();
        assert_eq!(log.name, log_name("shop"));
        assert_eq!(log.total_bytes, 2048.0);
        assert_eq!(log.used_bytes, 1024.0);
        assert_eq!(log.limit_bytes, Some(4096.0));

        let temp = reading(StoragePopulation::SharedTempdbDataFiles, None, Some("2048"), Some("1024"))
            .project("shop")
            .unwrap();
        assert_eq!(temp.name, tempdb_name());
        assert_eq!(temp.parts.len(), 1);
        assert_eq!(temp.parts[0].bytes, 512.0);

        let fg = reading(StoragePopulation::WritableOnlineDataFilegroups, Some("PRIMARY"), Some("2048"), Some("1024"))
            .project("shop")
            .unwrap();
        assert_eq!(fg.name, filegroup_name("shop", "PRIMARY"));

        assert!(
            reading(StoragePopulation::WritableOnlineDataFilegroups, None, Some("2048"), Some("1024"))
                .project("shop")
                .is_none(),
            "filegroup without native name is omitted"
        );
        assert!(reading(StoragePopulation::DatabaseTransactionLog, None, None, Some("1024")).project("shop").is_none());
    }
}
