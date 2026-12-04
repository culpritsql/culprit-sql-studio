//! A recorded native queue point is independent of the scan's unclocked aggregate signals.
use super::*;
use crate::support::request_memory::{Participant, qualified_participants_in};
use culprit_core::{MemoryParticipantMechanism, SourceState, telemetry::*};
use culprit_model::finding::{Actionability, WorkloadDependency};

const MAX_AFFECTED_REQUESTS: usize = 3;
const MAX_DISPLAYED_CONTEXTS: usize = 5;
const MAX_STATEMENT_CHARACTERS: usize = 512;
const MIN_CONCURRENT_RESERVATIONS: usize = 2;

pub(super) struct RecordedQueue<'s> {
    captured: &'s RequestMemorySnapshot,
    source_state: SourceState,
    participants: Vec<Participant<'s>>,
    waiting: Vec<usize>,
    reservations: Vec<Reservation>,
    investigation: QueueInvestigation,
    key: String,
}

pub(super) fn decide(snapshot: &Snapshot, access: culprit_core::EngineAccess) -> Option<RecordedQueue<'_>> {
    let captured = snapshot.pressure.as_ref()?.request_memory.as_ref()?;
    let database = captured.context.target.database()?;
    if !captured.is_valid()
        || !captured.context.has_qualified_local_owner()
        || !captured.context.target.snapshot_namespace_comparison(snapshot).allows_comparison()
    {
        return None;
    }
    let mut sources = snapshot.sources.iter().filter(|source| source.source == captured.source);
    let source = sources.next()?;
    if sources.next().is_some() || !matches!(source.state, SourceState::Collected | SourceState::Partial) {
        return None;
    }
    let observations: Vec<_> = captured.observations.iter().collect();
    let mut participants = qualified_participants_in(&captured.context, &observations, Some(source), access).ok()?;
    participants.sort_by(|left, right| left.key().cmp(right.key()));
    let waiting: Vec<_> = participants
        .iter()
        .enumerate()
        .filter(|(_, participant)| {
            participant.observation().state == ExecutionGrantState::Waiting && participant.request().is_some()
        })
        .map(|(index, _)| index)
        .collect();
    if waiting.is_empty() {
        return None;
    }
    let mut reservations = shared_reservations(&participants, &waiting, &database.database);
    reservations.sort_by_key(|reservation| {
        (reservation.role != ContextRole::OutputReservation, participants[reservation.index].key())
    });
    let investigation = investigation(&participants, &reservations);
    let identity = serde_json::to_vec(&(&captured.context, &captured.source, &captured.observed_at)).ok()?;
    Some(RecordedQueue {
        captured,
        source_state: source.state,
        participants,
        waiting,
        reservations,
        investigation,
        key: format!("recorded:{}", digest(&identity)),
    })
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

fn shared_reservations(participants: &[Participant<'_>], waiting: &[usize], database: &str) -> Vec<Reservation> {
    participants
        .iter()
        .enumerate()
        .filter(|(_, candidate)| {
            let observation = candidate.observation();
            observation.state == ExecutionGrantState::Granted
                && observation
                    .granted_kibibytes
                    .as_deref()
                    .is_some_and(|value| value.parse::<u64>().is_ok_and(|value| value > 0))
                && waiting.iter().any(|waiter| candidate.shares_admission_resource(&participants[*waiter], database))
        })
        .map(|(index, participant)| Reservation {
            index,
            role: if participant.mechanism() == Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait) {
                ContextRole::OutputReservation
            } else {
                ContextRole::Reservation
            },
        })
        .collect()
}

fn investigation(participants: &[Participant<'_>], reservations: &[Reservation]) -> QueueInvestigation {
    let mut resources = std::collections::BTreeMap::<_, std::collections::BTreeSet<_>>::new();
    for reservation in reservations {
        let participant = &participants[reservation.index];
        let resource = participant.resource().expect("a shared reservation has a qualified native resource");
        let request = participant.qualified_request().expect("a shared reservation has an original request identity");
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

pub(super) fn decision(case: &RecordedQueue<'_>) -> Decision<()> {
    let database = case.captured.context.target.database().expect("the typed case requires a database target");
    let mut decided = kit::decision((), &case.key, SubjectKind::Database, &database.database);
    decided.facts.workload_dependency = Some(WorkloadDependency::Independent);
    for (participant, role) in contexts(case) {
        decided.evidence.metrics.extend(context_metrics(participant, role));
    }
    decided
}

fn contexts<'a, 's>(case: &'a RecordedQueue<'s>) -> Vec<(&'a Participant<'s>, ContextRole)> {
    case.waiting
        .iter()
        .take(MAX_AFFECTED_REQUESTS)
        .map(|index| (*index, ContextRole::Waiting))
        .chain(case.reservations.iter().map(|reservation| (reservation.index, reservation.role)))
        .take(MAX_DISPLAYED_CONTEXTS)
        .map(|(index, role)| (&case.participants[index], role))
        .collect()
}

#[cfg(test)]
fn render(case: RecordedQueue<'_>, grammar: &culprit_core::dialect::GrammarProfile) -> Finding {
    kit::legacy(&DECLARATION, decision(&case), verdict(), words(&case, grammar))
}

pub(super) fn words(case: &RecordedQueue<'_>, grammar: &culprit_core::dialect::GrammarProfile) -> Words {
    let mut finding = Words::default();
    finding.title = t!("check.memory_queue.recorded.title");
    finding.summary = if case.source_state == SourceState::Partial {
        t!(
            "check.memory_queue.recorded.summary.partial",
            at = &case.captured.observed_at,
            n = case.waiting.len(),
            count = format::count(case.waiting.len() as f64)
        )
    } else {
        t!(
            "check.memory_queue.recorded.summary",
            at = &case.captured.observed_at,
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
    if case.source_state == SourceState::Partial {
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
fn context_metrics(participant: &Participant<'_>, role: ContextRole) -> Vec<culprit_check_kit::MetricEvidence> {
    let request = participant.request().expect("context attaches only to an admitted request");
    let native = request.key.request.as_ref().expect("an admitted request has its native identity");
    // Word supplies the bounded, grammar-masked preview, or the localized unavailable value.
    let mut metrics = vec![kit::text_metric(&format!("request-context:{}", participant.key()), String::new())];
    let memory = match role {
        ContextRole::Waiting => &participant.observation().requested_kibibytes,
        ContextRole::Reservation | ContextRole::OutputReservation => &participant.observation().granted_kibibytes,
    };
    if let Some(memory) = memory {
        metrics.push(kit::text_metric(&format!("request-memory:{}", participant.key()), memory));
    }
    metrics.push(kit::text_metric(&format!("request-identity:{}", participant.key()), &native.id));
    metrics
}

fn word_context(
    finding: &mut Words,
    participant: &Participant<'_>,
    role: ContextRole,
    grammar: &culprit_core::dialect::GrammarProfile,
) {
    let request = participant.request().expect("context attaches only to an admitted request");
    let native = request.key.request.as_ref().expect("an admitted grant request has its original request identity");
    let label = match role {
        ContextRole::Waiting => {
            t!("check.memory_queue.recorded.waiter", session = &request.key.session.id, request = &native.id)
        }
        ContextRole::Reservation => {
            t!("check.memory_queue.recorded.reservation", session = &request.key.session.id, request = &native.id)
        }
        ContextRole::OutputReservation => t!(
            "check.memory_queue.recorded.output_reservation",
            session = &request.key.session.id,
            request = &native.id
        ),
    };
    finding.metric_labels.push(label);
    finding.metric_texts.push(Some(statement_preview(participant.current_statement(), grammar)));
    let (memory, label) = match role {
        ContextRole::Waiting => {
            (&participant.observation().requested_kibibytes, t!("check.memory_queue.recorded.requested"))
        }
        ContextRole::Reservation | ContextRole::OutputReservation => {
            (&participant.observation().granted_kibibytes, t!("check.memory_queue.recorded.granted"))
        }
    };
    if let Some(memory) = memory {
        finding.metric_labels.push(label);
        finding.metric_texts.push(Some(format::digits(memory.clone())));
    }
    finding.metric_labels.push(t!("check.memory_queue.recorded.identity"));
    finding.metric_texts.push(Some(t!(
        "check.memory_queue.recorded.identity.value",
        session = &request.key.session.id,
        session_generation = &request.key.session.generation,
        request = &native.id,
        request_generation = &native.generation
    )));
}

fn statement_preview(statement: Option<&DefinitionPayload>, grammar: &culprit_core::dialect::GrammarProfile) -> String {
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

#[cfg(test)]
mod tests;
