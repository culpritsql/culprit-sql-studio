//! Bounds and classified issues for supplied plan-related event logs.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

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
        Self { input_bytes: 8 * 1024 * 1024, record_bytes: 256 * 1024, field_bytes: 64 * 1024, records: 4096 }
    }
    pub fn is_valid(self) -> bool {
        (1..=8 * 1024 * 1024).contains(&self.input_bytes)
            && (1..=256 * 1024).contains(&self.record_bytes)
            && (1..=64 * 1024).contains(&self.field_bytes)
            && (1..=4096).contains(&self.records)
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
