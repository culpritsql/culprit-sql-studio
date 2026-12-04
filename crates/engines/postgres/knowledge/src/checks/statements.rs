//! Native compilation and execution-worker measurements.

use culprit_model::{Counter, Severity, finding::Confidence, format, t};

use super::{Verdict, Words};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum JitChange {
    RoleOff,
    Raise { current: f64, target: f64 },
}

pub struct JitCase {
    pub elapsed_ms: f64,
    pub share: f64,
    pub change: JitChange,
    pub verdict: Verdict,
}

pub fn jit_overhead(
    jit_ms: Option<f64>,
    total_ms: f64,
    qualifying_daily_ms: Option<f64>,
    threshold: Option<&str>,
) -> Option<JitCase> {
    let jit = jit_ms.filter(|ms| ms.is_finite() && *ms >= 1_000.0)?;
    if !total_ms.is_finite() || total_ms <= 0.0 {
        return None;
    }
    let share = jit / total_ms;
    if share < 0.25 {
        return None;
    }
    let change = match threshold
        .and_then(|threshold| threshold.trim().parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value >= 0.0)
    {
        Some(current) => JitChange::Raise { current, target: (current.max(100_000.0) * 10.0).round() },
        None => JitChange::RoleOff,
    };
    let severity = if share >= 0.5 && qualifying_daily_ms.is_some_and(|daily| daily >= 60_000.0) {
        Severity::Medium
    } else {
        Severity::Low
    };
    Some(JitCase { elapsed_ms: jit, share, change, verdict: Verdict::improve(severity, Confidence::High) })
}

impl JitCase {
    pub fn title(&self, handle: &str, tense: &str) -> String {
        if self.share >= 0.5 {
            t!("check.jit_overhead.title.longer", tense = tense, handle = handle)
        } else {
            t!("check.jit_overhead.title.share", tense = tense, share = format::percent(self.share), handle = handle)
        }
    }

    pub fn summary(&self, per_run_ms: f64, mean_ms: f64, runs_phrase: &str, threshold: Option<&str>) -> String {
        [
            t!(
                "check.jit_overhead.summary.spent",
                per_run = format::duration(per_run_ms),
                run = format::duration(mean_ms),
                jit = format::duration(self.elapsed_ms),
                ran = runs_phrase
            ),
            match threshold {
                Some(threshold) => t!("check.jit_overhead.summary.threshold", threshold = threshold),
                None => t!("check.jit_overhead.summary.threshold_unread"),
            },
            t!("check.jit_overhead.summary.pays_off"),
        ]
        .join(" ")
    }
}

pub struct WorkerShortfall {
    pub requested: Counter,
    pub launched: Counter,
    pub verdict: Verdict,
}

pub fn worker_shortfall(
    requested: Option<Counter>,
    launched: Option<Counter>,
    executions: f64,
    stopped: bool,
) -> Option<WorkerShortfall> {
    let (requested, launched) = requested.zip(launched)?;
    (executions.is_finite() && executions > 0.0 && requested.get() > launched.get()).then_some(WorkerShortfall {
        requested,
        launched,
        verdict: Verdict::observe(stopped),
    })
}

impl WorkerShortfall {
    pub fn words(&self, handle: &str) -> Words {
        Words {
            title: t!("check.worker_shortfall.title", query = handle),
            summary: t!(
                "check.worker_shortfall.summary",
                requested = format::digits(self.requested.get().to_string()),
                launched = format::digits(self.launched.get().to_string())
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_workers_is_a_measurement_and_unknown_workers_cannot_establish_a_shortfall() {
        let requested = Some(Counter::new(4));
        assert!(worker_shortfall(requested, None, 1.0, false).is_none());
        let shortfall = worker_shortfall(requested, Some(Counter::new(0)), 1.0, true).unwrap();
        assert_eq!(shortfall.verdict.actionability, culprit_model::finding::Actionability::History);
        assert_eq!(shortfall.launched.get(), 0);
    }
}
