//! Bounds and classified issues for supplied plan-related event logs.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{Result, error_detail::CollectionStop};

pub const MAX_NATIVE_FAILURE_OBSERVATIONS: usize = 4096;

/// Native identity and disclosure policy for a retained event. The row owns its
/// event clock. A batch supplies only its independent acquisition bounds.
pub trait NativeFailureEvent: crate::EngineOwners<crate::EngineId> {
    fn position(&self) -> u32;
    fn valid_event(&self) -> bool;
    fn redact_event(&mut self);
    fn redact_event_for_sharing(&mut self) {
        self.redact_event();
    }
}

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
