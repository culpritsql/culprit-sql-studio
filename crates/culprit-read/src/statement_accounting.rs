//! Bounded, engine-aware accounting shared by owned native readers. No driver or scheduling dependencies.
use crate::ReadProgress;
use culprit_model::{
    dialect::GrammarProfile,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
};
use culprit_protocol::{
    CollectionStop, MAX_READ_TEMPLATE_PREVIEW_BYTES, MAX_READ_TEMPLATE_TEXT_BYTES, MAX_READ_TEMPLATES,
    ReadConnectionWork, ReadQueryMetrics, ReadStopCount, valid_read_templates,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};
// Leave room for every explicit unavailable state, including JSON escaping and enum metadata.
const UNAVAILABLE_PREVIEW_ALLOWANCE: usize = 128;
#[derive(Default)]
struct State {
    active: u32,
    untracked: u32,
    templates: BTreeMap<String, Accumulator>,
}
struct Accumulator {
    statement: DefinitionPayload,
    completed: u32,
    failures: u32,
    timeouts: u32,
    cancelled: u32,
    unconfirmed: u32,
    stop_causes: Vec<ReadStopCount>,
    rows: u64,
    bytes: u64,
    elapsed_ms: f64,
}
/// Client observations from the reader. A host can attach independent native session measurements.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct ClientReadMetrics {
    pub connection_work: Option<Box<ReadConnectionWork>>,
    pub active_tasks: u32,
    pub untracked_tasks: u32,
    pub templates: Vec<ReadQueryMetrics>,
}
impl ClientReadMetrics {
    pub fn has_unconfirmed_work(&self) -> bool {
        has_unconfirmed_client_work(self.connection_work.as_deref(), self.active_tasks, &self.templates)
    }
    pub fn is_valid(&self) -> bool {
        valid_client_work(self.connection_work.as_deref(), &self.templates)
    }
    pub fn task_count(&self) -> u64 {
        client_task_count(self.active_tasks, self.untracked_tasks, &self.templates)
    }
    pub fn charged_bytes(&self) -> Option<u64> {
        client_charged_bytes(&self.templates)
    }
    pub fn is_settled(&self) -> bool {
        client_is_settled(self.connection_work.as_deref(), self.active_tasks, self.untracked_tasks, &self.templates)
    }
    pub fn restricted(&self) -> culprit_model::Result<Self> {
        if !self.is_valid() {
            return Err(culprit_model::error_detail::DeliveryProblem::Integrity.error());
        }
        Ok(Self {
            connection_work: self.connection_work.clone(),
            active_tasks: self.active_tasks,
            untracked_tasks: self.untracked_tasks,
            templates: restrict_read_templates(&self.templates),
        })
    }
}

pub fn valid_client_work(connection: Option<&ReadConnectionWork>, templates: &[ReadQueryMetrics]) -> bool {
    connection.is_none_or(ReadConnectionWork::is_valid) && valid_read_templates(templates)
}

pub fn client_task_count(active_tasks: u32, untracked_tasks: u32, templates: &[ReadQueryMetrics]) -> u64 {
    u64::from(active_tasks)
        + u64::from(untracked_tasks)
        + templates.iter().map(|template| u64::from(template.completed_tasks)).sum::<u64>()
}

pub fn client_charged_bytes(templates: &[ReadQueryMetrics]) -> Option<u64> {
    templates.iter().try_fold(0u64, |sum, template| sum.checked_add(template.charged_value_bytes.parse().ok()?))
}

pub fn client_is_settled(
    connection: Option<&ReadConnectionWork>,
    active_tasks: u32,
    untracked_tasks: u32,
    templates: &[ReadQueryMetrics],
) -> bool {
    active_tasks == 0
        && untracked_tasks == 0
        && !has_unconfirmed_client_work(connection, active_tasks, templates)
        && templates.iter().all(|template| template.failures == 0)
}

/// A cost receipt must describe real, finished work. Native settlement is checked by its owner.
pub fn client_cost_fits(
    connection: Option<&ReadConnectionWork>,
    active_tasks: u32,
    untracked_tasks: u32,
    templates: &[ReadQueryMetrics],
    budget: &culprit_protocol::CollectionBudget,
) -> bool {
    budget.validate().is_ok()
        && valid_client_work(connection, templates)
        && client_is_settled(connection, active_tasks, untracked_tasks, templates)
        && !templates.is_empty()
        && templates.iter().all(|metric| metric.completed_tasks > 0)
        && client_task_count(active_tasks, untracked_tasks, templates) <= u64::from(budget.max_queries)
        && client_charged_bytes(templates).is_some_and(|bytes| bytes <= u64::from(budget.total_bytes))
}

pub fn restrict_read_templates(templates: &[ReadQueryMetrics]) -> Vec<ReadQueryMetrics> {
    templates
        .iter()
        .map(|metric| {
            let mut metric = metric.clone();
            if metric.statement.is_available() {
                metric.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
            }
            metric
        })
        .collect()
}

pub fn has_unconfirmed_client_work(
    connection: Option<&ReadConnectionWork>,
    active_tasks: u32,
    templates: &[ReadQueryMetrics],
) -> bool {
    connection.is_some_and(ReadConnectionWork::has_unconfirmed_work)
        || active_tasks > 0
        || templates.iter().any(|metric| metric.unconfirmed_cancellations > 0)
}
#[derive(Clone)]
pub struct ReadMetricsRecorder {
    grammar: &'static GrammarProfile,
    state: Arc<Mutex<State>>,
}
impl ReadMetricsRecorder {
    pub fn with_grammar(grammar: &'static GrammarProfile) -> Self {
        Self { grammar, state: Arc::new(Mutex::new(State::default())) }
    }

    pub fn begin(&self, sql: &str) -> Option<String> {
        let id = digest(sql.as_bytes());
        let mut state = self.state.lock().ok()?;
        state.active = state.active.saturating_add(1);
        if !state.templates.contains_key(&id) {
            if state.templates.len() == MAX_READ_TEMPLATES {
                state.untracked = state.untracked.saturating_add(1);
                return None;
            }
            let mut statement = if sql.len() <= MAX_READ_TEMPLATE_TEXT_BYTES {
                DefinitionPayload::sql_with_grammar(sql, self.grammar)
            } else {
                DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
            };
            if matches!(&statement,DefinitionPayload::Available {text,..} if text.len()>MAX_READ_TEMPLATE_TEXT_BYTES) {
                statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
            }
            state.templates.insert(
                id.clone(),
                Accumulator {
                    statement,
                    completed: 0,
                    failures: 0,
                    timeouts: 0,
                    cancelled: 0,
                    unconfirmed: 0,
                    stop_causes: vec![],
                    rows: 0,
                    bytes: 0,
                    elapsed_ms: 0.0,
                },
            );
        }
        Some(id)
    }
    pub fn finish(&self, id: Option<&str>, elapsed: Duration, progress: &ReadProgress, outcome: &ReadTaskOutcome) {
        let Ok(mut state) = self.state.lock() else { return };
        state.active = state.active.saturating_sub(1);
        let Some(metric) = id.and_then(|id| state.templates.get_mut(id)) else { return };
        metric.completed = metric.completed.saturating_add(1);
        metric.failures = metric.failures.saturating_add(u32::from(outcome.failed));
        metric.timeouts = metric.timeouts.saturating_add(u32::from(outcome.timed_out));
        metric.cancelled = metric.cancelled.saturating_add(u32::from(outcome.cancelled));
        metric.unconfirmed = metric.unconfirmed.saturating_add(u32::from(outcome.unconfirmed));
        if let Some(reason) = outcome.stop_cause {
            match metric.stop_causes.iter_mut().find(|cause| cause.reason == reason) {
                Some(cause) => cause.tasks = cause.tasks.saturating_add(1),
                None => metric.stop_causes.push(ReadStopCount { reason, tasks: 1 }),
            }
        }
        metric.rows = metric.rows.saturating_add(progress.rows.load(Ordering::Relaxed));
        metric.bytes = metric.bytes.saturating_add(progress.bytes.load(Ordering::Relaxed));
        metric.elapsed_ms += elapsed.as_secs_f64() * 1000.0;
    }
    pub fn snapshot(&self) -> Option<ClientReadMetrics> {
        let state = self.state.lock().ok()?;
        let mut preview_bytes = 0;
        let templates = state
            .templates
            .iter()
            .map(|(id, value)| {
                let mut statement = value.statement.clone();
                let size = serde_json::to_vec(&statement).ok().map(|bytes| bytes.len());
                match size {
                    Some(size)
                        if preview_bytes + size
                            <= MAX_READ_TEMPLATE_PREVIEW_BYTES - MAX_READ_TEMPLATES * UNAVAILABLE_PREVIEW_ALLOWANCE =>
                    {
                        preview_bytes += size
                    }
                    _ => statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized },
                }
                ReadQueryMetrics {
                    template_id: id.clone(),
                    statement,
                    completed_tasks: value.completed,
                    failures: value.failures,
                    timeouts: value.timeouts,
                    cancellations: value.cancelled,
                    unconfirmed_cancellations: value.unconfirmed,
                    stop_causes: value.stop_causes.clone(),
                    rows_decoded: value.rows.to_string(),
                    charged_value_bytes: value.bytes.to_string(),
                    client_elapsed_ms: value.elapsed_ms,
                }
            })
            .collect();
        Some(ClientReadMetrics {
            connection_work: None,
            active_tasks: state.active,
            untracked_tasks: state.untracked,
            templates,
        })
    }
}
#[derive(Default)]
pub struct ReadTaskOutcome {
    pub failed: bool,
    pub timed_out: bool,
    pub cancelled: bool,
    pub unconfirmed: bool,
    /// Supplied only by the original owner request; a generic error classification cannot supply this evidence.
    pub stop_cause: Option<CollectionStop>,
}
impl ReadTaskOutcome {
    /// Record the original request only; its native owner records final acknowledgement separately.
    pub fn stopped(reason: CollectionStop) -> Self {
        Self {
            failed: true,
            timed_out: reason == CollectionStop::TimedOut,
            cancelled: reason == CollectionStop::Cancelled,
            unconfirmed: false,
            stop_cause: reason.is_stop_request().then_some(reason),
        }
    }
}
