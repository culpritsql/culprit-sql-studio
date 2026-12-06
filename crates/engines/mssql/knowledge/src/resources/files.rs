//! Native file catalog values and the exact population behind their sizes.
use culprit_model::{Counter, Error, FileKind, Result, SharedResourceKind, time::ObservationBounds};
use culprit_protocol::{CollectionStop, CollectionTarget, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum StorageFileSizeBasis {
    Allocated,
    ContainerUsed,
    SnapshotMaximum,
    Unknown,
}

/// Native sys.database_files shape. It is not a portable filesystem or physical execution-owner identity.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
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
    pub const PAGE_SIZE_BYTES: u32 = 8192;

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
            return Err(culprit_model::locate_error!(storage_invalid()));
        }
        Ok(format!("file:{}", self.file_id))
    }

    pub fn fits_target(&self, target: &CollectionTarget) -> bool {
        target.engine() == crate::ID && target.database().is_some_and(|database| database.database == self.database)
    }
}

/// Stable native observation key for `sys.dm_io_virtual_file_stats` counters.
pub fn file_io_key(row: &culprit_model::resources::FileIoCounters) -> String {
    format!("{}:{}", row.native_database_id, row.file_id)
}

/// tempdb's log is an instance measurement. A database label or a data-file breakdown would change the population.
pub fn owns_shared_tempdb_log(context: &NativeReadContext, has_database: bool, has_parts: bool) -> bool {
    !has_database
        && !has_parts
        && context.has_qualified_local_owner()
        && matches!(
            (&context.target, &context.partition),
            (CollectionTarget::Shared(owner), SourcePartition::InstanceLocal { member: Some(member), .. })
                if owner.engine == crate::ID && owner.kind == SharedResourceKind::Instance && owner == member
        )
}

fn storage_native_code(value: &str) -> Option<u8> {
    value.parse::<u8>().ok().filter(|code| code.to_string() == value)
}
fn storage_positive(value: &str) -> bool {
    value.parse::<u32>().is_ok_and(|v| v > 0 && v.to_string() == value)
}
pub(super) fn storage_time(at: &str) -> bool {
    at.len() <= 64 && ObservationBounds::new(at, at).is_some()
}
pub(super) fn storage_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 512
}
fn storage_invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

pub(super) fn valid_counter(value: &str) -> bool {
    Counter::from_native_decimal(value).is_some()
}

impl MssqlDatabaseFile {
    pub fn decode(row: &crate::row::NativeRow) -> Result<Self> {
        use crate::row::{
            integer, invalid_data, optional_boolean, optional_counter, optional_text, signed_integer, text,
        };
        let required = |key| optional_counter(row, key)?.ok_or_else(invalid_data);
        let native_type = u8::try_from(integer(row, "file_type")?).map_err(|_| invalid_data())?;
        let native_state = u8::try_from(integer(row, "file_state")?).map_err(|_| invalid_data())?;
        let snapshot = optional_boolean(row, "database_is_snapshot")?;
        let profile = MssqlDatabaseFileProfile::from_native(native_type, native_state, snapshot);
        let used_pages = optional_counter(row, "used_pages")?;
        if used_pages.is_some() && !profile.used_pages_supported {
            return Err(invalid_data());
        }
        let file = MssqlDatabaseFile {
            native_object: "sys.database_files".into(),
            kind: profile.kind,
            size_basis: profile.size_basis,
            page_size_bytes: Self::PAGE_SIZE_BYTES,
            observed_at: text(row, "observed_at")?,
            database: text(row, "database_name")?,
            native_database_id: required("database_id")?,
            file_id: required("native_id")?,
            file_guid: optional_text(row, "file_guid")?,
            native_type: native_type.to_string(),
            type_description: optional_text(row, "file_type_desc")?,
            native_state: native_state.to_string(),
            state_description: optional_text(row, "file_state_desc")?,
            data_space_id: required("data_space_id")?,
            logical_name: text(row, "name")?,
            size_pages: required("size_pages")?,
            maximum_size_pages: signed_integer(row, "max_size_pages")?.to_string(),
            growth: required("growth")?,
            growth_is_percent: optional_boolean(row, "is_percent_growth")?,
            is_read_only: optional_boolean(row, "is_read_only")?,
            filegroup_read_only: optional_boolean(row, "filegroup_read_only")?,
            is_sparse: optional_boolean(row, "is_sparse")?,
            database_is_snapshot: snapshot,
            used_pages,
        };
        file.is_valid().then_some(file).ok_or_else(invalid_data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        FileKind, ResetMarker,
        resources::{FileIoContext, FileIoCounters, FileScope},
    };

    #[test]
    fn file_io_key_combines_native_database_id_and_file_id() {
        let row = |database_id: &str, file_id: &str| FileIoCounters {
            native_database_id: database_id.into(),
            database: Some("shop".into()),
            file_id: file_id.into(),
            native_name: None,
            native_type: None,
            kind: FileKind::Data,
            context: FileIoContext::STORAGE,
            scope: FileScope::Database,
            reset: ResetMarker::Unknown,
            reads: Counter::new(1),
            read_ms: None,
            queued_read_ms: None,
            read_bytes: None,
            writes: Counter::new(0),
            write_ms: None,
            queued_write_ms: None,
            write_bytes: None,
            logical_size: None,
            maximum_size: None,
            size_on_disk_bytes: None,
            sample_uptime_ms: None,
        };
        assert_eq!(file_io_key(&row("7", "1")), "7:1");
        assert_eq!(file_io_key(&row("2", "10")), "2:10");
        assert_ne!(file_io_key(&row("12", "3")), file_io_key(&row("1", "23")));
    }
}
