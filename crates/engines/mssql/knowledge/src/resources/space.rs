//! SQL Server allocation measurements from database logs, writable filegroups and shared tempdb.
use super::files::{owns_shared_tempdb_log, storage_name, storage_time, valid_counter};
use culprit_model::{FileKind, resources::FileScope};
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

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
        matches!(
            (self, kind, scope),
            (Self::DatabaseTransactionLog, FileKind::Log, FileScope::Database)
                | (Self::WritableOnlineDataFilegroups, FileKind::Data, FileScope::Database)
                | (Self::SharedTempdbDataFiles, FileKind::Temp, FileScope::Server)
                | (Self::SharedTempdbTransactionLog, FileKind::Log, FileScope::Server)
        )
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
        if self.population == StoragePopulation::SharedTempdbTransactionLog {
            source == crate::pressure_checks::allocation::LOG_CAPACITY_SOURCE
        } else {
            self.is_valid()
        }
    }

    pub fn has_shared_tempdb_log_owner(&self, context: Option<&NativeReadContext>) -> bool {
        context.is_some_and(|context| owns_shared_tempdb_log(context, self.database.is_some(), !self.parts.is_empty()))
    }
}
