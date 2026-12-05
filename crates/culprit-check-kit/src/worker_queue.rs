//! Qualified worker-queue evidence. The owner establishes what its historical counters measure.

use culprit_model::{Severity, finding::Confidence};

pub struct WorkerQueue {
    pub waiting: f64,
    pub total: Option<f64>,
    pub per_hour: Option<f64>,
    pub history: bool,
    pub severity: Severity,
    pub confidence: Confidence,
}
