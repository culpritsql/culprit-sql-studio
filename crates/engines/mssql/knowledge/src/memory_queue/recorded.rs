//! Decide which requests share a qualified memory-admission resource in one native point.

use super::*;
use crate::request_work::{
    memory::{
        ExecutionGrantState, RequestMemorySnapshot,
        participants::{Participant, qualified_participants},
    },
    participant::RequestObservation,
};
use culprit_model::Counter;
use culprit_model::finding::{Actionability, WorkloadDependency};
use culprit_model::{
    EngineOwners, SourceOutcome, SourceState,
    engine_access::EngineAccess,
    identity::ActivityKey,
    plan::{DefinitionPayload, digest},
    reports::memory_participants::MemoryParticipantMechanism,
};
use culprit_protocol::activity::{ActivityLock, NativeSessionDetails, RequestPoint};

const MAX_AFFECTED_REQUESTS: usize = 3;
const MAX_DISPLAYED_CONTEXTS: usize = 5;
const MAX_STATEMENT_CHARACTERS: usize = 512;
const MIN_CONCURRENT_RESERVATIONS: usize = 2;

/// Counts come from every qualified participant at this point. Only the bounded
/// display selection needs to carry a copy of the statement into the diagnosis.
#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct QueuePoint {
    key: String,
    source_state: SourceState,
    observed_at: String,
    database: String,
    waiting: usize,
    reservations: usize,
    has_ordinary_reservation: bool,
    investigation: QueueInvestigation,
    contexts: Vec<QueueParticipant>,
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model)]
struct QueueParticipant {
    key: String,
    request: ActivityKey,
    statement: Option<DefinitionPayload>,
    role: ContextRole,
    kibibytes: Option<Counter>,
}

impl QueueParticipant {
    fn selected<Request: RequestObservation>(
        participant: &Participant<'_, Request>,
        role: ContextRole,
    ) -> Option<Self> {
        let observation = participant.observation();
        let kibibytes = match role {
            ContextRole::Waiting => observation.requested_kibibytes,
            ContextRole::Reservation | ContextRole::OutputReservation => observation.granted_kibibytes,
        };
        Some(Self {
            key: participant.key().to_owned(),
            request: participant.qualified_request()?.clone(),
            statement: participant.current_statement().cloned(),
            role,
            kibibytes,
        })
    }
}

impl QueuePoint {
    pub fn from_recorded<N: NativeSessionDetails, L: ActivityLock>(
        captured: &RequestMemorySnapshot<RequestPoint<N, L>>,
        sources: &[SourceOutcome],
        access: EngineAccess,
    ) -> Option<Self> {
        access.require_owner(captured.context.target.engine()).ok()?;
        if !captured.is_valid() || !captured.context.has_qualified_local_owner() {
            return None;
        }
        let database = captured.context.target.database()?;
        let mut sources = sources.iter().filter(|source| *source.source == *captured.source);
        let source = sources.next()?;
        if sources.next().is_some() || !matches!(source.state, SourceState::Collected | SourceState::Partial) {
            return None;
        }
        let observations = captured.observations.iter().collect::<Vec<_>>();
        let mut participants = qualified_participants(&captured.context, &observations, Some(source)).ok()?;
        participants.retain(|row| row.qualified_request().is_some());
        participants.sort_by(|left, right| left.key().cmp(right.key()));
        let waiting = participants
            .iter()
            .filter(|row| row.observation().state == ExecutionGrantState::Waiting)
            .collect::<Vec<_>>();
        let reservations = shared_reservations(&participants, &waiting);
        let contexts = waiting
            .iter()
            .map(|&row| (row, ContextRole::Waiting))
            .take(MAX_AFFECTED_REQUESTS)
            .chain(reservations.iter().copied())
            .take(MAX_DISPLAYED_CONTEXTS)
            .map(|(row, role)| QueueParticipant::selected(row, role))
            .collect::<Option<Vec<_>>>()?;
        let identity = serde_json::to_vec(&(&captured.context, &captured.source, &captured.observed_at)).ok()?;
        Some(Self {
            key: format!("recorded:{}", digest(&identity)),
            source_state: source.state,
            observed_at: captured.observed_at.clone(),
            database: database.database.clone(),
            waiting: waiting.len(),
            reservations: reservations.len(),
            has_ordinary_reservation: reservations.iter().any(|(_, role)| *role == ContextRole::Reservation),
            investigation: investigation(&reservations),
            contexts,
        })
    }
}

pub(super) fn decide(point: &QueuePoint) -> Option<QueuePoint> {
    (point.waiting != 0).then(|| point.clone())
}

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
enum QueueInvestigation {
    Waiting,
    Concurrency,
    ClientOutput,
    ConcurrencyAndOutput,
}

fn shared_reservations<'a, 'r, Request>(
    participants: &'a [Participant<'r, Request>],
    waiting: &[&Participant<'_, Request>],
) -> Vec<(&'a Participant<'r, Request>, ContextRole)> {
    let mut waiters = std::collections::BTreeMap::<_, std::collections::BTreeSet<_>>::new();
    for row in waiting {
        if let (Some(resource), Some(request)) = (row.resource(), row.qualified_request()) {
            waiters.entry(resource).or_default().insert(request);
        }
    }
    let mut shared = participants
        .iter()
        .filter_map(|row| {
            let others = waiters.get(row.resource()?)?;
            let request = row.qualified_request()?;
            if !row.observation().has_positive_reservation() || others.len() == 1 && others.contains(request) {
                return None;
            }
            let role = match row.mechanism() {
                Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait) => ContextRole::OutputReservation,
                None => ContextRole::Reservation,
            };
            Some((row, role))
        })
        .collect::<Vec<_>>();
    // Preserve native key order within each role.
    shared.sort_by_key(|(_, role)| *role != ContextRole::OutputReservation);
    shared
}

fn investigation<Request>(reservations: &[(&Participant<'_, Request>, ContextRole)]) -> QueueInvestigation {
    let mut resources = std::collections::BTreeMap::<_, std::collections::BTreeSet<_>>::new();
    for (participant, _) in reservations {
        if let (Some(resource), Some(request)) = (participant.resource(), participant.qualified_request()) {
            resources.entry(resource).or_default().insert(request);
        }
    }
    let concurrent = resources.values().any(|requests| requests.len() >= MIN_CONCURRENT_RESERVATIONS);
    let output = reservations.iter().any(|(_, role)| *role == ContextRole::OutputReservation);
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

pub(super) fn decision(case: &QueuePoint) -> Decision<()> {
    let mut decided = kit::decision((), &case.key, SubjectKind::Database, &case.database);
    decided.facts.workload_dependency = Some(WorkloadDependency::Independent);
    for participant in &case.contexts {
        decided.evidence.metrics.extend(context_metrics(participant));
    }
    decided
}

pub(super) fn words(case: &QueuePoint, grammar: &culprit_model::GrammarProfile) -> Words {
    let mut finding = Words { title: t!("check.memory_queue.recorded.title"), ..Words::default() };
    finding.summary = if case.source_state == SourceState::Partial {
        t!(
            "check.memory_queue.recorded.summary.partial",
            at = format::moment(&case.observed_at),
            n = case.waiting,
            count = format::count(case.waiting as f64)
        )
    } else {
        t!(
            "check.memory_queue.recorded.summary",
            at = format::moment(&case.observed_at),
            count = format::count(case.waiting as f64)
        )
    };
    if case.has_ordinary_reservation {
        finding.summary.push(' ');
        finding.summary.push_str(&t!(
            "check.memory_queue.recorded.reservations",
            n = case.reservations,
            count = format::count(case.reservations as f64)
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
    for participant in &case.contexts {
        word_context(&mut finding, participant, grammar);
    }
    let omitted = case.waiting + case.reservations - case.contexts.len();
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

#[derive(Clone, Copy, PartialEq, Eq, EngineOwners)]
#[engine_owners(api = culprit_model)]
enum ContextRole {
    Waiting,
    Reservation,
    OutputReservation,
}
fn context_metrics(participant: &QueueParticipant) -> Vec<culprit_check_kit::MetricEvidence> {
    let request = &participant.request;
    let native = request.request.as_ref().expect("an admitted request has its native identity");
    // Word supplies the bounded, grammar-masked preview, or the localized unavailable value.
    let mut metrics = vec![text_metric(&format!("request-context:{}", participant.key), String::new())];
    if let Some(memory) = participant.kibibytes {
        metrics.push(text_metric(&format!("request-memory:{}", participant.key), memory));
    }
    metrics.push(text_metric(&format!("request-identity:{}", participant.key), &native.id));
    metrics
}

fn word_context(finding: &mut Words, participant: &QueueParticipant, grammar: &culprit_model::GrammarProfile) {
    let request = &participant.request;
    let native = request.request.as_ref().expect("an admitted grant request has its original request identity");
    let label = match participant.role {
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
    if let Some(memory) = participant.kibibytes {
        let label = match participant.role {
            ContextRole::Waiting => t!("check.memory_queue.recorded.requested"),
            ContextRole::Reservation | ContextRole::OutputReservation => t!("check.memory_queue.recorded.granted"),
        };
        finding.metric_labels.push(label);
        finding.metric_texts.push(Some(format::digits(memory.into())));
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
        Some(payload @ DefinitionPayload::Available { .. }) => payload.clone_redacted_for_grammar(grammar),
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

#[cfg(test)]
mod tests;
