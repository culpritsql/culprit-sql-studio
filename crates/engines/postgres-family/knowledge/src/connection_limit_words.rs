//! Explain what idle connections keep allocated on this engine.
use culprit_model::t;

pub fn idle() -> String {
    t!("check.worker_pressure.summary.idle_postgres")
}

pub fn fix() -> String {
    t!("check.worker_pressure.fix.postgres")
}
