use super::*;
use culprit_model::i18n::ReportText;
use culprit_model::{Error, SourceOutcome, format, key, locate_error, sections::RetainedFailureExplanation, t};
use culprit_model::{i18n::Message, message};

use culprit_check_kit::sections::failures::FailureSource;
use culprit_protocol::{DiagnosticInputQualification, reports::retained_failure_report::RetainedFailureReport};

pub fn explain<Source>(
    evidence: &MemoryFailureSnapshot,
    source: Option<&SourceOutcome>,
    input: DiagnosticInputQualification<Source>,
) -> Result<RetainedFailureReport<Source>> {
    let buffer = FailureSource::new(&evidence.source, &evidence.observations, evidence.resource.as_ref());
    if !evidence.is_valid() || !buffer.accepts(source) {
        return Err(locate_error!(Error::invalid(t!("view.memory_failures.invalid_capture"))));
    }
    let limitations = buffer.limitations(
        vec![
            message!("view.memory_failures.limit.retention").into(),
            message!("view.memory_failures.limit.clock").into(),
            message!("view.memory_failures.limit.attribution").into(),
        ],
        Vec::new(),
        source,
    );
    let summary = if buffer.count == 0 {
        t!("view.memory_failures.summary.empty")
    } else {
        t!("view.memory_failures.summary.retained", n = buffer.count, count = format::count(buffer.count as f64))
    };
    let entries = evidence
        .observations
        .iter()
        .map(|observation| {
            render(MemoryFailureCase { observation, cause: NativeMemoryCause::of(observation.oom_cause) })
        })
        .collect();
    Ok(RetainedFailureReport::new(input, source, super::REPORT_TITLE.display(), summary, limitations, entries))
}

struct MemoryFailureCase<'a> {
    observation: &'a MssqlOutOfMemoryObservation,
    cause: NativeMemoryCause,
}

/// These are the source's heuristic classifications. They identify an investigation, never a query owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NativeMemoryCause {
    Unknown,
    InMemoryOltp,
    EngineMemory,
    OperatingSystem,
    OtherInstances,
    NonSosLeak,
    ServerlessReclamation,
    SosLeak,
    BufferPoolShrink,
    InternalPool,
    SystemPool,
    QueryGrants,
    ReplicaWorkload,
    Unrecognized,
}

impl NativeMemoryCause {
    fn of(code: u8) -> Self {
        match code {
            0 => Self::Unknown,
            1 => Self::InMemoryOltp,
            2 => Self::EngineMemory,
            3 => Self::OperatingSystem,
            4 => Self::OtherInstances,
            5 => Self::NonSosLeak,
            6 => Self::ServerlessReclamation,
            7 => Self::SosLeak,
            8 => Self::BufferPoolShrink,
            9 => Self::InternalPool,
            10 => Self::SystemPool,
            11 => Self::QueryGrants,
            12 => Self::ReplicaWorkload,
            _ => Self::Unrecognized,
        }
    }

    fn messages(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Unknown => (
                key!("view.memory_failures.cause.unknown.title"),
                key!("view.memory_failures.cause.unknown.explanation"),
                key!("view.memory_failures.cause.unknown.investigation"),
            ),
            Self::InMemoryOltp => (
                key!("view.memory_failures.cause.in_memory.title"),
                key!("view.memory_failures.cause.in_memory.explanation"),
                key!("view.memory_failures.cause.in_memory.investigation"),
            ),
            Self::EngineMemory => (
                key!("view.memory_failures.cause.engine.title"),
                key!("view.memory_failures.cause.engine.explanation"),
                key!("view.memory_failures.cause.engine.investigation"),
            ),
            Self::OperatingSystem => (
                key!("view.memory_failures.cause.os.title"),
                key!("view.memory_failures.cause.os.explanation"),
                key!("view.memory_failures.cause.os.investigation"),
            ),
            Self::OtherInstances => (
                key!("view.memory_failures.cause.other_instances.title"),
                key!("view.memory_failures.cause.other_instances.explanation"),
                key!("view.memory_failures.cause.other_instances.investigation"),
            ),
            Self::NonSosLeak => (
                key!("view.memory_failures.cause.non_sos.title"),
                key!("view.memory_failures.cause.non_sos.explanation"),
                key!("view.memory_failures.cause.non_sos.investigation"),
            ),
            Self::ServerlessReclamation => (
                key!("view.memory_failures.cause.serverless.title"),
                key!("view.memory_failures.cause.serverless.explanation"),
                key!("view.memory_failures.cause.serverless.investigation"),
            ),
            Self::SosLeak => (
                key!("view.memory_failures.cause.sos.title"),
                key!("view.memory_failures.cause.sos.explanation"),
                key!("view.memory_failures.cause.sos.investigation"),
            ),
            Self::BufferPoolShrink => (
                key!("view.memory_failures.cause.shrink.title"),
                key!("view.memory_failures.cause.shrink.explanation"),
                key!("view.memory_failures.cause.shrink.investigation"),
            ),
            Self::InternalPool => (
                key!("view.memory_failures.cause.internal.title"),
                key!("view.memory_failures.cause.internal.explanation"),
                key!("view.memory_failures.cause.internal.investigation"),
            ),
            Self::SystemPool => (
                key!("view.memory_failures.cause.system.title"),
                key!("view.memory_failures.cause.system.explanation"),
                key!("view.memory_failures.cause.system.investigation"),
            ),
            Self::QueryGrants => (
                key!("view.memory_failures.cause.grants.title"),
                key!("view.memory_failures.cause.grants.explanation"),
                key!("view.memory_failures.cause.grants.investigation"),
            ),
            Self::ReplicaWorkload => (
                key!("view.memory_failures.cause.replicas.title"),
                key!("view.memory_failures.cause.replicas.explanation"),
                key!("view.memory_failures.cause.replicas.investigation"),
            ),
            Self::Unrecognized => (
                key!("view.memory_failures.cause.unrecognized.title"),
                key!("view.memory_failures.cause.unrecognized.explanation"),
                key!("view.memory_failures.cause.unknown.investigation"),
            ),
        }
    }
}

fn render(case: MemoryFailureCase<'_>) -> RetainedFailureExplanation {
    let (title, explanation, investigation) = case.cause.messages();
    RetainedFailureExplanation {
        position: case.observation.position,
        title: ReportText::from(Message::catalog(title, &[])),
        explanation: ReportText::from(Message::catalog(explanation, &[])),
        investigation: ReportText::from(Message::catalog(investigation, &[])),
        verify: ReportText::from(message!("view.memory_failures.verify")),
        title_message: None,
    }
}
