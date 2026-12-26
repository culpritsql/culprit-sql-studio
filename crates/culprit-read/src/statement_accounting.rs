//! Bounded, engine-aware accounting shared by owned native readers. No driver or scheduling dependencies.
use crate::ReadProgress;
use culprit_model::{
    MeasurementScope, Result,
    dialect::GrammarProfile,
    error::{StoppedRead, StoppedStatement, TimeLimit},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
};
use culprit_protocol::{
    CollectionStop, MAX_READ_TEMPLATE_PREVIEW_BYTES, MAX_READ_TEMPLATE_TEXT_BYTES, MAX_READ_TEMPLATES,
    ReadQueryMetrics, ReadStopCount, StatementTiming, read_metrics::ClientReadMetrics,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};
// Leave room for every explicit unavailable state, including JSON escaping and enum metadata.
const UNAVAILABLE_PREVIEW_ALLOWANCE: usize = 128;
fn ms(time: Duration) -> f64 {
    time.as_secs_f64() * 1000.0
}
/// A statement that ran out of time before its own limit was cut off by the limit of the whole read.
fn reached_limit(elapsed_ms: f64, statement_timeout: Option<Duration>) -> TimeLimit {
    if statement_timeout.is_some_and(|most| elapsed_ms >= ms(most)) { TimeLimit::Statement } else { TimeLimit::Capture }
}

/// For a read that no capture belongs to: its own error says where it stopped, and whether the stop was confirmed.
pub fn locate_stop<T>(result: Result<T>, read: Option<StoppedRead>) -> Result<T> {
    result.map_err(|error| {
        let stop_confirmed = CollectionStop::from_error(&error) != CollectionStop::CancellationUnconfirmed;
        error.with_stopped_read(read.map(|read| StoppedRead { stop_confirmed, ..read }))
    })
}

#[derive(Default)]
struct State {
    active: u32,
    untracked: u32,
    shortest: Option<Duration>,
    last: Option<LastStatement>,
    passed_loads: Vec<MeasurementScope>,
    templates: BTreeMap<String, Accumulator>,
}
impl State {
    /// Each page asks again, and each load is named once.
    fn passed_loads(&mut self, loads: &[MeasurementScope]) {
        for load in loads {
            if !self.passed_loads.contains(load) {
                self.passed_loads.push(*load);
            }
        }
    }
}
#[derive(Clone)]
struct LastStatement {
    account: StoppedStatement,
    failed: bool,
    /// The stop that its reader asked for.
    asked: Option<CollectionStop>,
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
    slowest: Option<(Duration, StatementTiming)>,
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
                    slowest: None,
                },
            );
        }
        Some(id)
    }
    pub fn finish(&self, id: Option<&str>, elapsed: Duration, progress: &ReadProgress, outcome: &ReadTaskOutcome) {
        self.record(id, elapsed, progress, outcome, true);
    }
    /// A statement that only cleans up after a read, such as a rollback. The read had ended before it.
    pub fn finish_cleanup(
        &self,
        id: Option<&str>,
        elapsed: Duration,
        progress: &ReadProgress,
        outcome: &ReadTaskOutcome,
    ) {
        self.record(id, elapsed, progress, outcome, false);
    }
    fn record(
        &self,
        id: Option<&str>,
        elapsed: Duration,
        progress: &ReadProgress,
        outcome: &ReadTaskOutcome,
        is_read: bool,
    ) {
        let Ok(mut state) = self.state.lock() else { return };
        state.active = state.active.saturating_sub(1);
        let round_trip = state.shortest;
        if !outcome.failed {
            state.shortest = Some(round_trip.map_or(elapsed, |shortest| shortest.min(elapsed)));
        }
        let first_row_ms = progress.first_row().map(|first| ms(first.min(elapsed)));
        if is_read {
            state.last = id.map(|id| {
                let round_trip_ms = round_trip.map(ms);
                let account =
                    StoppedStatement { template_id: id.into(), elapsed_ms: ms(elapsed), first_row_ms, round_trip_ms };
                LastStatement { account, failed: outcome.failed, asked: outcome.stop_cause }
            });
        }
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
        metric.elapsed_ms += ms(elapsed);
        if metric.slowest.is_none_or(|(before, _)| elapsed > before) {
            let timing = StatementTiming {
                first_row_ms,
                last_row_ms: progress.drained.load(Ordering::Relaxed).then(|| ms(elapsed)),
                round_trip_ms: round_trip.map(ms),
            };
            metric.slowest = Some((elapsed, timing));
        }
    }
    /// The source measured these loads, and they were low enough to go on.
    pub fn passed_loads(&self, loads: &[MeasurementScope]) {
        if let Ok(mut state) = self.state.lock() {
            state.passed_loads(loads);
        }
    }
    /// The last statement, if it failed, and the stop that its reader asked for. Without one the server ended it.
    pub fn stopped(&self) -> Option<(StoppedStatement, Option<CollectionStop>)> {
        self.last().filter(|last| last.failed).map(|last| (last.account, last.asked))
    }
    /// All that the statements themselves say about a read that ended early. Which part they were in, its caller knows.
    pub fn stopped_read(&self, statement_timeout: Option<Duration>) -> StoppedRead {
        let (statement, asked) = self.stopped().unzip();
        let out_of_time = statement.as_ref().filter(|_| asked.flatten() == Some(CollectionStop::TimedOut));
        let limit = out_of_time.map(|statement| reached_limit(statement.elapsed_ms, statement_timeout));
        StoppedRead { statement, limit, ..StoppedRead::ended() }
    }
    /// The last statement, if it ended well. Only its reader can say that it couldn't use the answer.
    pub fn answered(&self) -> Option<StoppedStatement> {
        self.last().filter(|last| !last.failed).map(|last| last.account)
    }
    fn last(&self) -> Option<LastStatement> {
        self.state.lock().ok()?.last.clone()
    }
    pub fn snapshot(&self) -> Option<ClientReadMetrics> {
        let state = self.state.lock().ok()?;
        let mut preview_bytes = 0;
        let templates = state
            .templates
            .iter()
            .map(|(id, value)| {
                let available = MAX_READ_TEMPLATE_PREVIEW_BYTES
                    - MAX_READ_TEMPLATES * UNAVAILABLE_PREVIEW_ALLOWANCE
                    - preview_bytes;
                let statement = match culprit_model::serialization::json_size(&value.statement, available) {
                    Ok(size) => {
                        preview_bytes += size;
                        value.statement.clone()
                    }
                    Err(_) => DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized },
                };
                ReadQueryMetrics {
                    template_id: id.clone(),
                    statement,
                    completed_tasks: value.completed,
                    failures: value.failures,
                    timeouts: value.timeouts,
                    cancellations: value.cancelled,
                    unconfirmed_cancellations: value.unconfirmed,
                    stop_causes: value.stop_causes.clone(),
                    rows_decoded: culprit_model::Counter::new(value.rows),
                    charged_value_bytes: culprit_model::Counter::new(value.bytes),
                    client_elapsed_ms: value.elapsed_ms,
                    slowest: value.slowest.map(|(_, timing)| timing),
                }
            })
            .collect();
        Some(ClientReadMetrics {
            connection_work: None,
            active_tasks: state.active,
            untracked_tasks: state.untracked,
            passed_loads: state.passed_loads.clone(),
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

#[cfg(test)]
mod tests;
