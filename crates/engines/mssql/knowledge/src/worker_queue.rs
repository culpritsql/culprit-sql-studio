//! The native worker-service queue, separate from configured connection slots.

use culprit_check_kit::worker_queue::WorkerQueue;
use culprit_model::{Severity, finding::Confidence};

/// How long a recorded wait must be before it ties the worker population to this database.
pub const QUALIFYING_WAIT_MS: f64 = 60_000.0;

pub fn assess(waiting: f64, total: Option<f64>, hours: Option<f64>, database_history: bool) -> Option<WorkerQueue> {
    let per_hour = total.zip(hours).map(|(total, hours)| total / hours);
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
