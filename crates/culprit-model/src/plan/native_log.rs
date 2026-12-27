//! Bounds and classified issues for supplied plan-related event logs.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{Result, deadlock::Deadlock, error_detail::CollectionStop};

pub const MAX_NATIVE_FAILURE_OBSERVATIONS: usize = 4096;

/// Distinguish positions in one supplied capture. The enclosing capture qualifies the source.
pub fn failure_position_key(native: &str, position: u32) -> Result<String> {
    if position as usize >= MAX_NATIVE_FAILURE_OBSERVATIONS {
        return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
    }
    crate::Digest::json(&(native, position))
        .map(crate::Digest::into_string)
        .map_err(|_| crate::locate_error!(CollectionStop::InvalidPage.error()))
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeLogLimits {
    pub input_bytes: usize,
    pub record_bytes: usize,
    pub field_bytes: usize,
    pub records: usize,
}
impl Default for NativeLogLimits {
    fn default() -> Self {
        Self { input_bytes: 1024 * 1024, record_bytes: 64 * 1024, field_bytes: 32 * 1024, records: 1024 }
    }
}
impl NativeLogLimits {
    /// Standalone Extended Events default bounds (up to 8 MiB so standard 5 MB SQL Server `system_health_*.xel`
    /// rollover files and multi-session deadlock XML payloads decode without artificial truncation).
    pub const fn portable_events() -> Self {
        Self {
            input_bytes: 8 * 1024 * 1024,
            record_bytes: 256 * 1024,
            field_bytes: 64 * 1024,
            records: MAX_NATIVE_FAILURE_OBSERVATIONS,
        }
    }
    pub fn is_valid(self) -> bool {
        (1..=8 * 1024 * 1024).contains(&self.input_bytes)
            && (1..=256 * 1024).contains(&self.record_bytes)
            && (1..=64 * 1024).contains(&self.field_bytes)
            && (1..=MAX_NATIVE_FAILURE_OBSERVATIONS).contains(&self.records)
            && self.field_bytes <= self.record_bytes
            && self.record_bytes <= self.input_bytes
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "field", rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum NativeLogProblem {
    InvalidLimits,
    InputLimit,
    InputChanged,
    RecordLimit,
    RecordBytes,
    FieldBytes,
    InvalidUtf8,
    InvalidEncoding,
    MalformedRecord,
    DuplicateField,
    InvalidField(String),
    CsvColumnCount,
    NativeShape,
    UnsupportedVersion,
    UnsupportedEvent,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct NativeLogIssue {
    /// Zero-based supplied record position, not an occurrence identity across acquisitions.
    pub position: u32,
    pub problem: NativeLogProblem,
}

/// Where one event stands in the file that a person supplied.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ImportedEventLocation {
    /// Zero-based position in `evidence.observations` within this supplied artifact.
    pub position: u32,
    /// Byte offset of the block that holds the event. `None` for a format without blocks.
    #[ts(type = "number | null")]
    pub buffer_offset: Option<u64>,
    /// Byte offset of the event record within the supplied artifact.
    #[ts(type = "number")]
    pub event_offset: u64,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ImportedEventDeadlock {
    /// Position in this artifact only; graph IDs do not prove a distinct native occurrence across imports.
    pub position: u32,
    pub graph: Deadlock,
}
