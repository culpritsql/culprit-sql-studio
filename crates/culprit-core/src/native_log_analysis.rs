//! Local supplied-log analysis is neither a verified external feed nor a database snapshot.
#[cfg(test)]
export_bindings!(NativeLogFormat, NativeLogArtifact, NativeLogAnalysis, ImportedNativeEvents,);

use crate::{RetainedFailureReport, facts::EngineFact};
use culprit_model::coverage::{SourceOutcome, SourceState};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_mssql::native_failures::extended_events::MssqlExtendedEventsSnapshot;
use culprit_mssql_portable::plan::MssqlExtendedEventObservation;
use culprit_postgres_knowledge::native_failures::log::{PostgresLogFailureObservation, PostgresLogFailuresSnapshot};

/// Decoded rows from one explicitly selected input. No supplied file claims a shared resource.
pub enum ImportedLogRows {
    Mssql(Vec<MssqlExtendedEventObservation>),
    Postgres(Vec<PostgresLogFailureObservation>),
}

impl ImportedLogRows {
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Mssql(rows) => rows.is_empty(),
            Self::Postgres(rows) => rows.is_empty(),
        }
    }

    pub fn into_evidence(self, source: String, observed_from: String, observed_until: String) -> Option<EngineFact> {
        let evidence: EngineFact = match self {
            Self::Mssql(observations) => {
                MssqlExtendedEventsSnapshot { source, observed_from, observed_until, resource: None, observations }
                    .into()
            }
            Self::Postgres(observations) => {
                PostgresLogFailuresSnapshot { source, observed_from, observed_until, resource: None, observations }
                    .into()
            }
        };
        evidence.is_valid_native_failures_read().then_some(evidence)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum NativeLogFormat {
    PostgresJson,
    PostgresCsv13,
    PostgresCsv,
    /// Explicit XML exported from Extended Events; binary .xel files are refused on this route.
    MssqlExtendedEventsXml,
    /// Explicit binary SQL Server Extended Events (.xel) artifact; XML text is refused on this route.
    MssqlExtendedEventsXel,
}

use culprit_model::plan::{NativeLogIssue, NativeLogProblem};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
pub struct NativeLogArtifact {
    pub format: NativeLogFormat,
    /// SHA-256 of exactly the supplied/read prefix. This identifies an artifact, never a native incident or host.
    pub sha256: String,
    pub bytes: u64,
    /// The whole supplied buffer/file was read without a known change. This does not promise an atomic native log.
    pub complete: bool,
    pub limitation: Option<NativeLogProblem>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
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
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
pub struct ImportedNativeEvents {
    pub timeline: Vec<crate::ChangeEvent>,
    pub unplaced_positions: Vec<u32>,
    pub deadlocks: Vec<ImportedEventDeadlock>,
    pub locations: Vec<ImportedEventLocation>,
}

use culprit_mssql_portable::plan::{ImportedEventDeadlock, ImportedEventLocation};

#[cfg(test)]
mod tests {
    use super::ImportedLogRows;

    #[test]
    fn supplied_rows_require_ordered_utc_capture_bounds_for_each_owner() {
        let start = "2026-01-10T01:00:00Z";
        let end = "2026-01-10T01:00:01Z";
        for (from, until, allowed) in
            [(start, end, true), (end, start, false), (start, "2026-01-10T02:00:01+01:00", false)]
        {
            for rows in [ImportedLogRows::Mssql(vec![]), ImportedLogRows::Postgres(vec![])] {
                assert!(rows.is_empty());
                assert_eq!(rows.into_evidence("supplied".into(), from.into(), until.into()).is_some(), allowed);
            }
        }
    }
}
