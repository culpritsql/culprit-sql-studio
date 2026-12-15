//! One bounded local intake over the provider's acquisition-independent parser. No workspace, credentials or source
//! database are touched, and a native database name never establishes resource ownership or feed publication.
use chrono::{SecondsFormat, Utc};
use culprit_core::{ChangeEvent, RetainedFailureReport, facts::EngineFact};
use culprit_model::error_detail::CollectionStop;
use culprit_model::limits::{OperationGuard, OperationHandle};
use culprit_model::{
    coverage::{SourceOutcome, SourceState},
    error::{Error, ErrorCode, Result},
    message,
    plan::{NativeLogIssue, NativeLogLimits, NativeLogProblem, digest},
    t,
};
use culprit_mssql_portable::plan::{ImportedEventDeadlock, ImportedEventLocation, MssqlExtendedEventObservation};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Decoded rows from one explicitly selected input. No supplied file claims a shared resource.
pub enum ImportedLogRows {
    Mssql(Vec<MssqlExtendedEventObservation>),
    Postgres(Vec<culprit_core::facts::postgres::OfflinePostgresLogObservation>),
}

impl ImportedLogRows {
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Mssql(rows) => rows.is_empty(),
            Self::Postgres(rows) => rows.is_empty(),
        }
    }

    pub fn into_evidence(self, source: String, observed_from: String, observed_until: String) -> Option<EngineFact> {
        match self {
            Self::Mssql(observations) => culprit_core::facts::mssql::unowned_extended_events_fact(
                observations,
                source,
                observed_from,
                observed_until,
            ),
            Self::Postgres(observations) => culprit_core::facts::postgres::unowned_log_failures_fact(
                observations,
                source,
                observed_from,
                observed_until,
            ),
        }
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

impl NativeLogFormat {
    /// Typed refusal when an embedding host disables or refuses a native log format.
    pub fn unsupported_error(self) -> Error {
        Error::new(ErrorCode::Unsupported, t!("native_logs.unsupported_format"))
    }
}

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
    pub timeline: Vec<ChangeEvent>,
    pub unplaced_positions: Vec<u32>,
    pub deadlocks: Vec<ImportedEventDeadlock>,
    pub locations: Vec<ImportedEventLocation>,
}

pub mod formats;
mod mssql;
mod postgres;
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
    let input =
        formats::INPUTS.iter().find(|entry| entry.format == analysis.input.format).ok_or_else(invalid_capture)?;
    let owner = roster.require(input.engine)?;
    if &analysis.evidence.engine() != input.engine
        || analysis.native_events.as_ref().is_some_and(|events| {
            events.deadlocks.iter().any(|entry| entry.graph.advice_engine().is_some_and(|id| id != input.engine))
        })
        || !analysis.evidence.project_unowned_native_failures(input.engine, disclosure)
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
    input: &[u8],
    format: NativeLogFormat,
    limits: NativeLogLimits,
    started: String,
    complete_input: bool,
    input_problem: Option<NativeLogProblem>,
) -> Result<NativeLogAnalysis> {
    let artifact = NativeLogArtifact {
        format,
        sha256: digest(input),
        bytes: input.len() as u64,
        complete: complete_input,
        limitation: if complete_input { None } else { Some(input_problem.unwrap_or(NativeLogProblem::InputLimit)) },
    };
    let decoded = decode(input, format, limits, complete_input, &artifact.sha256)?;
    let source_name = match format {
        NativeLogFormat::MssqlExtendedEventsXml => "supplied-mssql-event-xml",
        NativeLogFormat::MssqlExtendedEventsXel => "supplied-mssql-event-xel",
        _ => "supplied-postgres-log",
    };
    let partial = !complete_input || decoded.stopped.is_some() || !decoded.issues.is_empty();
    let reason = partial.then(|| message!("native_logs.partial"));
    let source = SourceOutcome {
        source: culprit_model::SourceId::parse(source_name)?,
        state: if partial {
            SourceState::Partial
        } else if decoded.observations.is_empty() {
            SourceState::Empty
        } else {
            SourceState::Collected
        },
        reason: reason.map(culprit_model::LocalizedText::new),
    };
    let evidence =
        decoded.observations.into_evidence(source_name.into(), started, utc_now()).ok_or_else(invalid_capture)?;
    let report = culprit_core::analysis::native_failures::explain(&evidence, Some(&source))?;
    Ok(NativeLogAnalysis {
        input: artifact,
        evidence,
        source,
        records_examined: decoded.records_examined,
        non_failure_records: decoded.non_failure_records,
        issues: decoded.issues,
        stopped: decoded.stopped,
        report,
        native_events: decoded.native_events,
    })
}

struct DecodedLog {
    observations: ImportedLogRows,
    issues: Vec<NativeLogIssue>,
    stopped: Option<NativeLogProblem>,
    records_examined: u32,
    non_failure_records: u32,
    native_events: Option<ImportedNativeEvents>,
}

fn decode(
    input: &[u8],
    format: NativeLogFormat,
    limits: NativeLogLimits,
    complete: bool,
    artifact: &str,
) -> Result<DecodedLog> {
    Ok(match format {
        NativeLogFormat::MssqlExtendedEventsXml => mssql::decode(input, limits, artifact),
        NativeLogFormat::MssqlExtendedEventsXel => mssql::decode_xel(input, limits, artifact),
        _ => postgres::decode(input, format, limits, complete),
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
mod event_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod boundary_tests {
    #[test]
    fn native_logs_submodules_contain_zero_provider_imports_or_engine_fact_matches() {
        for (name, source) in [
            ("formats.rs", include_str!("native_logs/formats.rs")),
            ("postgres.rs", include_str!("native_logs/postgres.rs")),
            ("mssql.rs", include_str!("native_logs/mssql.rs")),
        ] {
            assert!(!source.contains("EngineFact"), "{name} must not match or construct EngineFact");
            assert!(!source.contains("_provider"), "{name} must not import any provider crate");
        }
    }
}
