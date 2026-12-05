//! SQL Server native database-file observations and shared tempdb log ownership rules.
use super::*;
use crate::telemetry::storage::{storage_invalid, storage_native_code, storage_positive, storage_scope_fits_source};
use crate::{FileKind, FileScope};

/// Native sys.database_files shape. It is not a portable filesystem or physical execution-owner identity.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct MssqlDatabaseFile {
    pub native_object: String,
    pub kind: FileKind,
    pub size_basis: StorageFileSizeBasis,
    pub page_size_bytes: u32,
    pub observed_at: String,
    pub database: String,
    pub native_database_id: String,
    pub file_id: String,
    pub file_guid: Option<String>,
    pub native_type: String,
    pub type_description: Option<String>,
    pub native_state: String,
    pub state_description: Option<String>,
    pub data_space_id: String,
    pub logical_name: String,
    /// Native size in 8-KiB pages; FILESTREAM reports used container size, and snapshots report maximum size.
    pub size_pages: String,
    /// Native -1 is unbounded-by-this-setting, not measured filesystem space. Zero disables growth.
    pub maximum_size_pages: String,
    pub growth: String,
    pub growth_is_percent: Option<bool>,
    pub is_read_only: Option<bool>,
    pub filegroup_read_only: Option<bool>,
    pub is_sparse: Option<bool>,
    pub database_is_snapshot: Option<bool>,
    /// FILEPROPERTY SpaceUsed only for a readable online ROWS file; other file types stay unknown.
    pub used_pages: Option<String>,
}

/// One native catalog policy shared by acquisition and admission of saved evidence. Sparse-file flags stay
/// independent: they do not establish database snapshot identity, and offline snapshot files may not be sparse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MssqlDatabaseFileProfile {
    pub kind: FileKind,
    pub size_basis: StorageFileSizeBasis,
    pub used_pages_supported: bool,
}
impl MssqlDatabaseFileProfile {
    pub fn from_native(native_type: u8, native_state: u8, database_is_snapshot: Option<bool>) -> Self {
        Self {
            kind: match native_type {
                0 => FileKind::Data,
                1 => FileKind::Log,
                _ => FileKind::Other,
            },
            size_basis: match (database_is_snapshot, native_type) {
                (Some(true), _) => StorageFileSizeBasis::SnapshotMaximum,
                (Some(false), 0 | 1) => StorageFileSizeBasis::Allocated,
                (Some(false), 2) => StorageFileSizeBasis::ContainerUsed,
                _ => StorageFileSizeBasis::Unknown,
            },
            used_pages_supported: native_type == 0 && native_state == 0,
        }
    }
}
impl MssqlDatabaseFile {
    pub const PAGE_SIZE_BYTES: u32 = culprit_mssql::storage_file_census::PAGE_SIZE_BYTES;

    pub fn is_valid(&self) -> bool {
        let (Some(native_type), Some(native_state)) =
            (storage_native_code(&self.native_type), storage_native_code(&self.native_state))
        else {
            return false;
        };
        let profile = MssqlDatabaseFileProfile::from_native(native_type, native_state, self.database_is_snapshot);
        self.native_object == "sys.database_files"
            && self.page_size_bytes == Self::PAGE_SIZE_BYTES
            && self.kind == profile.kind
            && self.size_basis == profile.size_basis
            && (self.used_pages.is_none() || profile.used_pages_supported)
            && storage_time(&self.observed_at)
            && storage_name(&self.database)
            && storage_name(&self.logical_name)
            && storage_positive(&self.native_database_id)
            && storage_positive(&self.file_id)
            && self.file_guid.as_deref().is_none_or(storage_name)
            && [&self.type_description, &self.state_description]
                .into_iter()
                .all(|v| v.as_deref().is_none_or(storage_name))
            && [&self.data_space_id, &self.size_pages, &self.growth].into_iter().all(|v| valid_counter(v))
            && (self.maximum_size_pages == "-1" || valid_counter(&self.maximum_size_pages))
            && self.used_pages.as_deref().is_none_or(valid_counter)
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(storage_invalid()));
        }
        Ok(format!("file:{}", self.file_id))
    }

    pub(in crate::telemetry) fn fits_target(&self, target: &CollectionTarget) -> bool {
        target.engine() == crate::engine_ids::MSSQL
            && target.database().is_some_and(|database| database.database == self.database)
    }

    pub fn fits_source(&self, source: &CollectionDescription) -> bool {
        self.fits_target(&source.target) && storage_scope_fits_source(source, &self.observed_at, Some(&self.database))
    }
}

pub(in crate::telemetry) fn database_file_observation<'a>(
    body: &'a crate::ObservationBody,
    target: &CollectionTarget,
) -> Option<(&'a str, Option<&'a str>)> {
    match body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlDatabaseFile(file),
        )) if file.fits_target(target) => Some((&file.observed_at, Some(file.database.as_str()))),
        _ => None,
    }
}

pub(in crate::telemetry) fn is_shared_tempdb_log_owner(context: &NativeReadContext) -> bool {
    let _ = FileScope::Server;
    context.has_qualified_local_owner()
        && matches!(
            (&context.target, &context.partition),
            (CollectionTarget::Shared(owner), SourcePartition::InstanceLocal { member: Some(member), .. })
                if owner.engine == crate::engine_ids::MSSQL
                    && owner.kind == SharedResourceKind::Instance
                    && owner == member
        )
}
