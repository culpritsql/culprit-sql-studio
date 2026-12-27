//! One bounded local intake over the provider's acquisition-independent parser. No workspace, credentials or source
//! database are touched, and a native database name never establishes resource ownership or feed publication.
use chrono::{SecondsFormat, Utc};
use culprit_core::{ChangeEvent, RetainedFailureReport, facts::EngineFact};
use culprit_model::error_detail::CollectionStop;
use culprit_model::limits::{OperationGuard, OperationHandle};
use culprit_model::{
    OriginalDigest,
    coverage::{SourceOutcome, SourceState},
    error::{Error, ErrorCode, Result},
    message,
    plan::{ImportedEventDeadlock, ImportedEventLocation, NativeLogIssue, NativeLogLimits, NativeLogProblem, digest},
    t,
};
use culprit_protocol::own_logs::{LogEvents, SuppliedLog};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
pub struct NativeLogArtifact {
    pub format: NativeLogFormat,
    /// SHA-256 of exactly the supplied/read prefix. This identifies an artifact, never a native incident or host.
    pub sha256: OriginalDigest,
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
    pub timeline: Vec<ChangeEvent>,
    pub unplaced_positions: Vec<u32>,
    pub deadlocks: Vec<ImportedEventDeadlock>,
    pub locations: Vec<ImportedEventLocation>,
}

impl From<LogEvents<culprit_core::JobExecutionIdentity>> for ImportedNativeEvents {
    fn from(events: LogEvents<culprit_core::JobExecutionIdentity>) -> Self {
        let LogEvents { timeline, unplaced_positions, deadlocks, locations } = events;
        Self { timeline, unplaced_positions, deadlocks, locations }
    }
}

mod formats;
pub use formats::NativeLogFormat;
use std::{io::Read, path::Path};

pub const LOG_IMPORT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn invalid_capture() -> Error {
    Error::invalid(t!("native_logs.invalid_capture"))
}

/// The selected importer determines the native evidence owner. A nested graph cannot choose another dialect.
/// Project the evidence and its advice together at the display boundary. Local reads keep their original
/// observations. Unowned log evidence uses the same engine projection as shared snapshot observations.
pub fn prepare_presentation(
    mut analysis: NativeLogAnalysis,
    roster: &culprit_model::Roster,
    disclosure: culprit_model::AdviceDisclosure,
) -> Result<(NativeLogAnalysis, culprit_model::AdvicePresentation)> {
    let engine = analysis.input.format.engine();
    let owner = roster.require(engine)?;
    if &analysis.evidence.engine() != engine
        || analysis.native_events.as_ref().is_some_and(|events| {
            events.deadlocks.iter().any(|entry| entry.graph.advice_engine().is_some_and(|id| id != engine))
        })
        || !analysis.evidence.project_unowned_native_failures(engine, disclosure)
    {
        return Err(invalid_capture());
    }
    Ok((analysis, culprit_model::AdvicePresentation::for_owner(disclosure, owner)))
}

/// The existing blocking-work owner retains the file/permit while a dropped caller cancels the bounded intake.
pub async fn open_selected_file(
    blocking: &crate::BlockingPool,
    path: std::path::PathBuf,
    format: NativeLogFormat,
    limits: NativeLogLimits,
) -> Result<NativeLogAnalysis> {
    validate_limits(limits)?;
    let guard = OperationGuard::new(LOG_IMPORT_TIMEOUT)?;
    let operation = guard.handle();
    let remaining = operation.remaining();
    let language = culprit_model::i18n::current();
    tokio::time::timeout(
        remaining,
        blocking.run(move || {
            culprit_model::i18n::scope(&language.code, || analyze_file_with(&path, format, limits, &operation))
        }),
    )
    .await
    .map_err(|_| CollectionStop::TimedOut.error())?
}

pub fn analyze_bytes(input: &[u8], format: NativeLogFormat, limits: NativeLogLimits) -> Result<NativeLogAnalysis> {
    let guard = OperationGuard::new(LOG_IMPORT_TIMEOUT)?;
    analyze_bytes_with(input, format, limits, &guard.handle())
}

/// Supplied text uses the caller's existing deadline and cancellation owner; it never opens a path or connection.
pub fn analyze_bytes_with(
    input: &[u8],
    format: NativeLogFormat,
    limits: NativeLogLimits,
    operation: &OperationHandle,
) -> Result<NativeLogAnalysis> {
    validate_limits(limits)?;
    check(operation)?;
    let started = utc_now();
    let prefix = &input[..input.len().min(limits.input_bytes)];
    let result = analyze(prefix, format, limits, started, input.len() <= limits.input_bytes, None)?;
    check(operation)?;
    Ok(result)
}

/// Inspect an explicitly selected regular local file. The size-plus-one read is bounded even if the file grows.
pub fn analyze_file(path: &Path, format: NativeLogFormat, limits: NativeLogLimits) -> Result<NativeLogAnalysis> {
    let guard = OperationGuard::new(LOG_IMPORT_TIMEOUT)?;
    analyze_file_with(path, format, limits, &guard.handle())
}

/// The same bounded owner accepts an explicit operation handle; cancellation never publishes a partial success.
pub fn analyze_file_with(
    path: &Path,
    format: NativeLogFormat,
    limits: NativeLogLimits,
    operation: &OperationHandle,
) -> Result<NativeLogAnalysis> {
    validate_limits(limits)?;
    check(operation)?;
    let started = utc_now();
    let initial = std::fs::metadata(path).map_err(read_failed)?;
    if !initial.is_file() {
        return Err(not_regular_file());
    }
    check(operation)?;
    let file = crate::private_fs::open_regular(path).map_err(read_failed)?;
    let opened = file.metadata().map_err(read_failed)?;
    if !opened.is_file() {
        return Err(not_regular_file());
    }
    let mut file = file;
    let mut bytes = read_bounded(&mut file, limits.input_bytes, operation)?;
    let after = file.metadata().map_err(read_failed)?;
    let changed = opened.len() != after.len() || opened.modified().ok() != after.modified().ok();
    let complete = !changed && bytes.len() <= limits.input_bytes && bytes.len() as u64 == opened.len();
    bytes.truncate(limits.input_bytes);
    check(operation)?;
    let result = analyze(&bytes, format, limits, started, complete, changed.then_some(NativeLogProblem::InputChanged))?;
    check(operation)?;
    Ok(result)
}

fn validate_limits(limits: NativeLogLimits) -> Result<()> {
    if limits.is_valid() { Ok(()) } else { Err(Error::invalid(t!("native_logs.invalid_limits"))) }
}

fn analyze(
    bytes: &[u8],
    format: NativeLogFormat,
    limits: NativeLogLimits,
    started: String,
    complete_input: bool,
    input_problem: Option<NativeLogProblem>,
) -> Result<NativeLogAnalysis> {
    let artifact = NativeLogArtifact {
        format,
        sha256: digest(bytes).into(),
        bytes: bytes.len() as u64,
        complete: complete_input,
        limitation: if complete_input { None } else { Some(input_problem.unwrap_or(NativeLogProblem::InputLimit)) },
    };
    let input = format.input();
    let supplied = SuppliedLog { bytes, limits, complete: complete_input, artifact: &artifact.sha256 };
    let records = input.read(&supplied, started, utc_now);
    let evidence = records.rows.ok_or_else(invalid_capture)?;
    let partial = !complete_input || records.stopped.is_some() || !records.issues.is_empty();
    let reason = partial.then(|| message!("native_logs.partial"));
    let source = SourceOutcome {
        source: culprit_model::SourceId::parse(input.names.source)?,
        state: if partial {
            SourceState::Partial
        } else if evidence.native_failures_count() == Some(0) {
            SourceState::Empty
        } else {
            SourceState::Collected
        },
        reason: reason.map(culprit_model::LocalizedText::new),
    };
    let report = culprit_core::analysis::native_failures::explain(&evidence, Some(&source))?;
    Ok(NativeLogAnalysis {
        input: artifact,
        evidence,
        source,
        records_examined: records.records_examined,
        non_failure_records: records.non_failure_records,
        issues: records.issues,
        stopped: records.stopped,
        report,
        native_events: records.events.map(ImportedNativeEvents::from),
    })
}

fn read_bounded(reader: &mut impl Read, limit: usize, operation: &OperationHandle) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 8192];
    while bytes.len() <= limit {
        check(operation)?;
        let allowed = chunk.len().min(limit + 1 - bytes.len());
        let read = reader.read(&mut chunk[..allowed]).map_err(read_failed)?;
        check(operation)?;
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
    Ok(bytes)
}
fn check(operation: &OperationHandle) -> Result<()> {
    if operation.is_cancelled() {
        return Err(CollectionStop::Cancelled.error());
    }
    if operation.remaining().is_zero() {
        return Err(CollectionStop::TimedOut.error());
    }
    Ok(())
}
fn utc_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true)
}
fn not_regular_file() -> Error {
    Error::invalid(t!("native_logs.not_regular_file"))
}
fn read_failed(error: std::io::Error) -> Error {
    let code = match error.kind() {
        std::io::ErrorKind::NotFound => ErrorCode::NotFound,
        std::io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
        _ => ErrorCode::InvalidInput,
    };
    Error::new(code, t!("native_logs.read_failed"))
}

#[cfg(test)]
fn named(name: &str) -> NativeLogFormat {
    NativeLogFormat::named(name).unwrap()
}

#[cfg(test)]
mod event_tests;
#[cfg(test)]
mod recorded_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod boundary_tests {
    #[test]
    fn native_logs_submodules_contain_zero_provider_imports_or_engine_fact_matches() {
        let formats = include_str!("native_logs/formats.rs");
        assert!(!formats.contains("EngineFact"), "formats.rs must not match or construct EngineFact");
        assert!(!formats.contains("_provider"), "formats.rs must not import any provider crate");
    }
}
