use std::cmp::Reverse;

use super::*;
use culprit_model::i18n::ReportText;
use culprit_model::{
    Error, SourceOutcome, SourceState, format, key, locate_error, sections::RetainedFailureExplanation, t,
};
use culprit_model::{i18n::Message, message};

use crate::activity::reads::visibility::missing_right;
use culprit_check_kit::sections::failures::FailureSource;
use culprit_model::i18n::MessageValue;
use culprit_protocol::{
    DiagnosticInputIneligibility, DiagnosticInputQualification, reports::retained_failure_report::RetainedFailureReport,
};

pub fn explain<Source>(
    evidence: &MemoryFailureSnapshot,
    source: Option<&SourceOutcome>,
    input: DiagnosticInputQualification<Source>,
) -> Result<RetainedFailureReport<Source>> {
    let buffer = FailureSource::new(&evidence.source, &evidence.observations, evidence.resource.as_ref());
    if !evidence.is_valid() || !buffer.accepts(source) {
        return Err(locate_error!(Error::invalid(t!("view.memory_failures.invalid_capture"))));
    }
    let pool = evidence.resource.as_ref().filter(|resource| resource.kind == SharedResourceKind::Pool);
    let mut hidden = Vec::new();
    if pool.is_some()
        && matches!(
            input,
            DiagnosticInputQualification::Ineligible { reason: DiagnosticInputIneligibility::NativeEpochUnavailable }
        )
    {
        let start = message!("view.memory_failures.limit.pool_start");
        hidden.push(Message::paragraph(vec![start, missing_right()]).into());
    }
    let limitations = buffer.limitations(
        vec![
            message!("view.memory_failures.limit.retention").into(),
            message!("view.memory_failures.limit.clock").into(),
            message!("view.memory_failures.limit.attribution").into(),
        ],
        hidden,
        source,
    );
    let summary = match buffer.count {
        // Only a finished read of the whole view knows what SQL Server recorded.
        0 if source.is_some_and(|source| source.state == SourceState::Empty) => {
            t!("view.memory_failures.summary.none_recorded")
        }
        0 => t!("view.memory_failures.summary.empty"),
        count => t!("view.memory_failures.summary.retained", n = count, count = format::count(count as f64)),
    };
    // The server wrote all of them by one clock, so the newest one can come first. No other clock is compared with it.
    let mut newest_first: Vec<_> = evidence.observations.iter().collect();
    newest_first.sort_by_key(|failure| Reverse(&failure.event_time_without_offset));
    let entries = newest_first
        .into_iter()
        .map(|observation| {
            render(MemoryFailureCase { observation, cause: NativeMemoryCause::of(observation.oom_cause) }, pool)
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

/// When it happened, SQL Server's own names for it, and the memory of the process if SQL Server gave the numbers.
fn recorded(observation: &MssqlOutOfMemoryObservation) -> Message {
    let (used, target) = (observation.process_memory_usage_mb, observation.committed_memory_target_mb);
    message!(
        "view.memory_failures.recorded",
        time = MessageValue::Timestamp(observation.event_time_without_offset.clone()),
        cause = MessageValue::state_word(&observation.oom_cause_desc),
        factor = MessageValue::state_word(&observation.oom_factor_desc),
        sized = MessageValue::keyword(if used > 0 && target > 0 { "yes" } else { "no" }),
        used = MessageValue::Digits(used.to_string()),
        target = MessageValue::Digits(target.to_string())
    )
}

fn render(case: MemoryFailureCase<'_>, pool: Option<&SharedResourceIdentity>) -> RetainedFailureExplanation {
    let (title, explanation, investigation) = case.cause.messages();
    let mut explanation = vec![Message::catalog(explanation, &[]), recorded(case.observation)];
    let mut investigation = vec![Message::catalog(investigation, &[])];
    if let Some(pool) = pool {
        let pool = MessageValue::name(&pool.native.id);
        explanation.push(message!("view.memory_failures.pool.scope", pool = pool));
        investigation.extend([message!("view.memory_failures.pool.next_step"), missing_right()]);
    }
    RetainedFailureExplanation {
        position: case.observation.position,
        title: ReportText::from(Message::catalog(title, &[])),
        explanation: Message::paragraph(explanation).into(),
        investigation: Message::paragraph(investigation).into(),
        verify: ReportText::from(message!("view.memory_failures.verify")),
        title_message: None,
    }
}
