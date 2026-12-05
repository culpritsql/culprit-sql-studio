//! Decide which requests share a qualified memory-admission resource in one native point.

use super::*;
use culprit_model::finding::{Actionability, WorkloadDependency};
use culprit_model::{
    EngineOwners, SourceState,
    identity::{ActivityKey, NativeIdentity},
    plan::DefinitionPayload,
};

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueuePoint {
    pub key: String,
    pub source_state: SourceState,
    pub observed_at: String,
    pub database: String,
    pub participants: Vec<QueueParticipant>,
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueueParticipant {
    pub key: String,
    pub request: ActivityKey,
    pub statement: Option<DefinitionPayload>,
    pub resource: Option<NativeIdentity>,
    pub waiting: bool,
    pub granted: bool,
    pub requested_kibibytes: Option<String>,
    pub granted_kibibytes: Option<String>,
    pub output_reservation: bool,
}

pub(super) fn decide(point: &QueuePoint) -> Option<RecordedQueue> {
    let waiting: Vec<_> = point
        .participants
        .iter()
        .enumerate()
        .filter_map(|(index, participant)| participant.waiting.then_some(index))
        .collect();
    if waiting.is_empty() {
        return None;
    }
    let mut reservations = shared_reservations(&point.participants, &waiting);
    reservations.sort_by_key(|reservation| {
        (reservation.role != ContextRole::OutputReservation, &point.participants[reservation.index].key)
    });
    let investigation = investigation(&point.participants, &reservations);
    Some(RecordedQueue { point: point.clone(), waiting, reservations, investigation })
}

const MAX_AFFECTED_REQUESTS: usize = 3;
pub const MAX_DISPLAYED_CONTEXTS: usize = 5;
pub const MAX_STATEMENT_CHARACTERS: usize = 512;
const MIN_CONCURRENT_RESERVATIONS: usize = 2;

pub(super) struct RecordedQueue {
    point: QueuePoint,
    waiting: Vec<usize>,
    reservations: Vec<Reservation>,
    investigation: QueueInvestigation,
}

struct Reservation {
    index: usize,
    role: ContextRole,
}

#[derive(Clone, Copy)]
enum QueueInvestigation {
    Waiting,
    Concurrency,
    ClientOutput,
    ConcurrencyAndOutput,
}

fn shared_reservations(participants: &[QueueParticipant], waiting: &[usize]) -> Vec<Reservation> {
    participants
        .iter()
        .enumerate()
        .filter(|(_, candidate)| {
            candidate.granted
                && candidate
                    .granted_kibibytes
                    .as_deref()
                    .is_some_and(|count| count.parse::<u64>().is_ok_and(|count| count > 0))
                && candidate.resource.as_ref().is_some_and(|resource| {
                    waiting.iter().any(|waiter| {
                        let waiter = &participants[*waiter];
                        waiter.resource.as_ref() == Some(resource) && waiter.request != candidate.request
                    })
                })
        })
        .map(|(index, participant)| Reservation {
            index,
            role: if participant.output_reservation {
                ContextRole::OutputReservation
            } else {
                ContextRole::Reservation
            },
        })
        .collect()
}

fn investigation(participants: &[QueueParticipant], reservations: &[Reservation]) -> QueueInvestigation {
    let mut resources = std::collections::BTreeMap::<_, std::collections::BTreeSet<_>>::new();
    for reservation in reservations {
        let participant = &participants[reservation.index];
        let resource = participant.resource.as_ref().expect("a shared reservation has a qualified native resource");
        let request = &participant.request;
        resources.entry(resource).or_default().insert(request);
    }
    let concurrent = resources.values().any(|requests| requests.len() >= MIN_CONCURRENT_RESERVATIONS);
    let output = reservations.iter().any(|reservation| reservation.role == ContextRole::OutputReservation);
    match (concurrent, output) {
        (false, false) => QueueInvestigation::Waiting,
        (true, false) => QueueInvestigation::Concurrency,
        (false, true) => QueueInvestigation::ClientOutput,
        (true, true) => QueueInvestigation::ConcurrencyAndOutput,
    }
}

pub(super) fn verdict() -> Verdict {
    Verdict {
        actionability: Actionability::Information,
        ..kit::verdict(Category::Configuration, Severity::Low, Confidence::High)
    }
}

pub(super) fn decision(case: &RecordedQueue) -> Decision<()> {
    let mut decided = kit::decision((), &case.point.key, SubjectKind::Database, &case.point.database);
    decided.facts.workload_dependency = Some(WorkloadDependency::Independent);
    for (participant, role) in contexts(case) {
        decided.evidence.metrics.extend(context_metrics(participant, role));
    }
    decided
}

fn contexts(case: &RecordedQueue) -> Vec<(&QueueParticipant, ContextRole)> {
    case.waiting
        .iter()
        .take(MAX_AFFECTED_REQUESTS)
        .map(|index| (*index, ContextRole::Waiting))
        .chain(case.reservations.iter().map(|reservation| (reservation.index, reservation.role)))
        .take(MAX_DISPLAYED_CONTEXTS)
        .map(|(index, role)| (&case.point.participants[index], role))
        .collect()
}

pub(super) fn words(case: &RecordedQueue, grammar: &culprit_model::GrammarProfile) -> Words {
    let mut finding = Words { title: t!("check.memory_queue.recorded.title"), ..Words::default() };
    finding.summary = if case.point.source_state == SourceState::Partial {
        t!(
            "check.memory_queue.recorded.summary.partial",
            at = &case.point.observed_at,
            n = case.waiting.len(),
            count = format::count(case.waiting.len() as f64)
        )
    } else {
        t!(
            "check.memory_queue.recorded.summary",
            at = &case.point.observed_at,
            count = format::count(case.waiting.len() as f64)
        )
    };
    if case.reservations.iter().any(|reservation| reservation.role == ContextRole::Reservation) {
        finding.summary.push(' ');
        finding.summary.push_str(&t!(
            "check.memory_queue.recorded.reservations",
            n = case.reservations.len(),
            count = format::count(case.reservations.len() as f64)
        ));
    }
    if matches!(case.investigation, QueueInvestigation::Concurrency | QueueInvestigation::ConcurrencyAndOutput) {
        finding.summary.push(' ');
        finding.summary.push_str(&t!("check.memory_queue.recorded.concurrency"));
    }
    if matches!(case.investigation, QueueInvestigation::ClientOutput | QueueInvestigation::ConcurrencyAndOutput) {
        finding.summary.push(' ');
        finding.summary.push_str(&t!("check.memory_queue.recorded.output_context"));
    }
    finding.impact_label_key = key!("check.memory_queue.recorded.impact").into();
    finding.impact_label = t!("check.memory_queue.recorded.impact");
    let display = contexts(case);
    for &(participant, role) in &display {
        word_context(&mut finding, participant, role, grammar);
    }
    let omitted = case.waiting.len() + case.reservations.len() - display.len();
    if omitted > 0 {
        finding.caveats.push(t!("check.memory_queue.recorded.omitted", count = format::count(omitted as f64)));
    }
    finding.caveats.extend([
        t!("view.request_memory.limit.ownership"),
        t!("view.request_memory.limit.population"),
        t!("view.request_memory.limit.measurements"),
    ]);
    if case.point.source_state == SourceState::Partial {
        finding.caveats.push(t!("view.memory_participants.limit.source_partial"));
    }
    let (fix, verify) = match case.investigation {
        QueueInvestigation::Waiting => {
            (t!("view.request_memory.waiting.investigation"), vec![t!("view.request_memory.verify")])
        }
        QueueInvestigation::Concurrency => {
            (t!("check.memory_queue.recorded.concurrency_investigation"), vec![t!("view.request_memory.verify")])
        }
        QueueInvestigation::ClientOutput => {
            (t!("view.request_memory.output_wait.investigation"), vec![t!("view.request_memory.output_wait.verify")])
        }
        QueueInvestigation::ConcurrencyAndOutput => (
            format!(
                "{} {}",
                t!("check.memory_queue.recorded.concurrency_investigation"),
                t!("view.request_memory.output_wait.investigation")
            ),
            vec![t!("view.request_memory.verify"), t!("view.request_memory.output_wait.verify")],
        ),
    };
    finding.fix = Some(Fix { summary: fix, sql: None, cost: None });
    finding.verify = verify;
    finding
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ContextRole {
    Waiting,
    Reservation,
    OutputReservation,
}
fn context_metrics(participant: &QueueParticipant, role: ContextRole) -> Vec<culprit_check_kit::MetricEvidence> {
    let request = &participant.request;
    let native = request.request.as_ref().expect("an admitted request has its native identity");
    // Word supplies the bounded, grammar-masked preview, or the localized unavailable value.
    let mut metrics = vec![text_metric(&format!("request-context:{}", &participant.key), String::new())];
    let memory = match role {
        ContextRole::Waiting => &participant.requested_kibibytes,
        ContextRole::Reservation | ContextRole::OutputReservation => &participant.granted_kibibytes,
    };
    if let Some(memory) = memory {
        metrics.push(text_metric(&format!("request-memory:{}", &participant.key), memory));
    }
    metrics.push(text_metric(&format!("request-identity:{}", &participant.key), &native.id));
    metrics
}

fn word_context(
    finding: &mut Words,
    participant: &QueueParticipant,
    role: ContextRole,
    grammar: &culprit_model::GrammarProfile,
) {
    let request = &participant.request;
    let native = request.request.as_ref().expect("an admitted grant request has its original request identity");
    let label = match role {
        ContextRole::Waiting => {
            t!("check.memory_queue.recorded.waiter", session = &request.session.id, request = &native.id)
        }
        ContextRole::Reservation => {
            t!("check.memory_queue.recorded.reservation", session = &request.session.id, request = &native.id)
        }
        ContextRole::OutputReservation => {
            t!("check.memory_queue.recorded.output_reservation", session = &request.session.id, request = &native.id)
        }
    };
    finding.metric_labels.push(label);
    finding.metric_texts.push(Some(statement_preview(participant.statement.as_ref(), grammar)));
    let (memory, label) = match role {
        ContextRole::Waiting => (&participant.requested_kibibytes, t!("check.memory_queue.recorded.requested")),
        ContextRole::Reservation | ContextRole::OutputReservation => {
            (&participant.granted_kibibytes, t!("check.memory_queue.recorded.granted"))
        }
    };
    if let Some(memory) = memory {
        finding.metric_labels.push(label);
        finding.metric_texts.push(Some(format::digits(memory.clone())));
    }
    finding.metric_labels.push(t!("check.memory_queue.recorded.identity"));
    finding.metric_texts.push(Some(t!(
        "check.memory_queue.recorded.identity.value",
        session = &request.session.id,
        session_generation = &request.session.generation,
        request = &native.id,
        request_generation = &native.generation
    )));
}

fn statement_preview(statement: Option<&DefinitionPayload>, grammar: &culprit_model::GrammarProfile) -> String {
    let safe = match statement {
        Some(DefinitionPayload::Available { text, .. }) => DefinitionPayload::sql_with_grammar(text, grammar),
        _ => return t!("check.memory_queue.recorded.statement_unavailable"),
    };
    let DefinitionPayload::Available { text, .. } = safe else {
        return t!("check.memory_queue.recorded.statement_unavailable");
    };
    let mut preview: String = text.chars().take(MAX_STATEMENT_CHARACTERS).collect();
    if text.chars().count() > MAX_STATEMENT_CHARACTERS {
        preview.push('…');
    }
    preview
}

fn text_metric(key: &str, value: impl Into<String>) -> culprit_check_kit::MetricEvidence {
    culprit_check_kit::MetricEvidence {
        key: Some(culprit_model::MetricKey::parse(key).expect("a qualified request metric key")),
        value: culprit_check_kit::MetricValue::Text(value.into()),
    }
}
