use super::{FileIoContext, FileScope, FileSize, FileSizeLimit};
use crate::{Counter, FileKind, ResetMarker, ids::valid_evidence_key as valid_key, time::valid_reset};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct FileIoCounters {
    pub native_database_id: String,
    pub database: Option<String>,
    pub file_id: String,
    pub native_name: Option<String>,
    pub native_type: Option<String>,
    pub kind: FileKind,
    pub context: FileIoContext,
    pub scope: FileScope,
    pub reset: ResetMarker,
    pub reads: Counter,
    pub read_ms: Option<Counter>,
    /// Cumulative read latency introduced by native I/O resource governance, in milliseconds.
    pub queued_read_ms: Option<Counter>,
    pub read_bytes: Option<Counter>,
    pub writes: Counter,
    pub write_ms: Option<Counter>,
    /// Cumulative write latency introduced by native I/O resource governance, in milliseconds.
    pub queued_write_ms: Option<Counter>,
    pub write_bytes: Option<Counter>,
    /// Catalog gauge, independent of cumulative I/O and physical disk allocation.
    pub logical_size: Option<FileSize>,
    pub maximum_size: Option<FileSizeLimit>,
    pub size_on_disk_bytes: Option<Counter>,
    /// Native uptime ticks, when available. These are neither a UTC timestamp nor a reset generation.
    pub sample_uptime_ms: Option<Counter>,
}
impl FileIoCounters {
    pub fn is_valid(&self) -> bool {
        valid_key(&self.native_database_id)
            && self.context.is_valid()
            && valid_key(&self.file_id)
            && [&self.database, &self.native_name, &self.native_type]
                .into_iter()
                .all(|value| value.as_deref().is_none_or(|value| !value.is_empty() && value.len() <= 2048))
            && valid_reset(&self.reset)
            && self.maximum_size.as_ref().is_none_or(FileSizeLimit::is_valid)
    }
}

#[cfg(test)]
mod tests;
