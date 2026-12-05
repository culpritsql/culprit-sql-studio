//! The native worker-service queue, separate from configured connection slots.

use culprit_check_kit::worker_queue::WorkerQueue;
use culprit_model::{Severity, finding::Confidence};

/// How long a recorded wait must be before it ties the worker population to this database.
pub const QUALIFYING_WAIT_MS: f64 = 60_000.0;

pub fn assess(waiting: f64, total: Option<f64>, hours: Option<f64>, database_history: bool) -> Option<WorkerQueue> {
    let measured_hours = hours.filter(|hours| hours.is_finite() && *hours >= culprit_model::time::RATE_MIN_HOURS);
    let per_hour = total.zip(measured_hours).map(|(total, hours)| total / hours);
    let history = database_history && per_hour.is_some_and(|rate| rate >= 10_000.0);
    if waiting <= 0.0 && !history {
        return None;
    }
    Some(WorkerQueue {
        waiting,
        total,
        per_hour,
        history,
        severity: if waiting >= 5.0 && history {
            Severity::High
        } else if waiting >= 5.0 || (history && per_hour.is_some_and(|rate| rate >= QUALIFYING_WAIT_MS)) {
            Severity::Medium
        } else {
            Severity::Low
        },
        confidence: match (history, waiting > 0.0) {
            (true, true) => Confidence::High,
            (true, false) => Confidence::Medium,
            _ => Confidence::Low,
        },
    })
}

pub fn words(
    queue: culprit_check_kit::worker_queue::WorkerQueue,
    uptime_hours: Option<f64>,
    engine: &str,
) -> culprit_check_kit::Words {
    use culprit_check_kit::worker_queue::{seen_once, uptime_words};
    use culprit_model::{Fix, format, t};

    let culprit_check_kit::worker_queue::WorkerQueue { waiting, total, per_hour, history, .. } = queue;
    let count = format::count(waiting);
    let title = if waiting > 0.0 {
        t!("check.worker_pressure.title.waiting", n = waiting, count = &count)
    } else {
        t!(
            "check.worker_pressure.title.waited",
            time = format::duration(total.unwrap_or(0.0)),
            since = uptime_words(uptime_hours, engine, false)
        )
    };
    let mut words = culprit_check_kit::Words { title, ..Default::default() };
    let mut parts = Vec::new();
    if history {
        parts.push(t!(
            "check.worker_pressure.summary.history",
            since = uptime_words(uptime_hours, engine, true),
            time = format::duration(total.unwrap_or(0.0)),
            per_hour = format::duration(per_hour.unwrap_or(0.0))
        ));
    }
    if waiting > 0.0 {
        parts.push(t!("check.worker_pressure.summary.waiting", n = waiting, count = &count));
    }
    parts.push(t!("check.worker_pressure.summary.symptom"));
    words.summary = parts.join(" ");
    words.impact_label = t!("check.worker_pressure.impact.threadpool");
    if !history {
        words.caveats.push(seen_once());
    }
    words.fix = Some(Fix { summary: t!("check.worker_pressure.fix.threadpool"), sql: None, cost: None });
    words.verify = vec![t!("check.worker_pressure.verify.threadpool")];

    words
}
