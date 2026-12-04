//! Local supplied-log analysis is neither a verified external feed nor a database snapshot.
#[cfg(feature = "telemetry")]
use crate::{RetainedFailureReport, SourceOutcome, SourceState, facts::EngineFact};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum NativeLogFormat {
    PostgresJson,
    PostgresCsv13,
    PostgresCsv,
    /// Explicit XML exported from Extended Events; binary .xel files are refused on this route.
    MssqlExtendedEventsXml,
    /// Explicit binary SQL Server Extended Events (.xel) artifact; XML text is refused on this route.
    MssqlExtendedEventsXel,
}

pub use culprit_model::plan::{NativeLogIssue, NativeLogLimits, NativeLogProblem};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct NativeLogArtifact {
    pub format: NativeLogFormat,
    /// SHA-256 of exactly the supplied/read prefix. This identifies an artifact, never a native incident or host.
    pub sha256: String,
    pub bytes: u64,
    /// The whole supplied buffer/file was read without a known change. This does not promise an atomic native log.
    pub complete: bool,
    pub limitation: Option<NativeLogProblem>,
}

#[cfg(feature = "telemetry")]
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct NativeLogAnalysis {
    pub input: NativeLogArtifact,
    /// UTC capture bounds describe local intake, independently from each native event clock. Resource is unowned.
    pub evidence: EngineFact,
    pub source: SourceOutcome,
    pub records_examined: u32,
    pub non_failure_records: u32,
    pub issues: Vec<NativeLogIssue>,
    pub stopped: Option<NativeLogProblem>,
    pub report: RetainedFailureReport,
    /// Supplied XML is an unverified artifact, not a qualified native feed or current database owner.
    pub native_events: Option<ImportedNativeEvents>,
}
#[cfg(feature = "telemetry")]
impl NativeLogAnalysis {
    /// Only the requested local intake/decoding is complete. Native retention, incident counts and ownership remain
    /// unqualified even when this is true or the supplied artifact has no failure rows.
    pub fn is_read_complete(&self) -> bool {
        self.input.complete
            && self.issues.is_empty()
            && self.stopped.is_none()
            && matches!(self.source.state, SourceState::Collected | SourceState::Empty)
    }
}

/// UTC placement uses only the event's own explicit offset or session clock. Unplaced positions retain their native clock in evidence.
#[cfg(feature = "telemetry")]
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
pub struct ImportedNativeEvents {
    pub timeline: Vec<crate::ChangeEvent>,
    pub unplaced_positions: Vec<u32>,
    pub deadlocks: Vec<ImportedEventDeadlock>,
    pub locations: Vec<ImportedEventLocation>,
}

pub use culprit_mssql_portable::plan::{
    ExtendedEventsBatch, ExtendedEventsFormat, ImportedEventDeadlock, ImportedEventLocation,
};
