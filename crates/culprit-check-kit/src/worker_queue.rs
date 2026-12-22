//! Qualified worker-queue evidence. The owner establishes what its historical counters measure.

use culprit_model::{EngineOwners, Severity, finding::Confidence, format, t};

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct WorkerQueue {
    pub waiting: f64,
    pub total: Option<f64>,
    pub per_hour: Option<f64>,
    pub history: bool,
    pub severity: Severity,
    pub confidence: Confidence,
}

/// A single sighting at the moment of the scan, with nothing on record: worth watching, not acting on.
pub fn seen_once() -> String {
    t!("common.caveat.seen_once", waits = t!("core.dashboard.tile.waits"), now = t!("core.dashboard.tile.now"))
}

pub fn uptime_words(hours: Option<f64>, engine: &str, opening: bool) -> String {
    match (hours, opening) {
        (Some(h), opening) if h >= 47.0 => {
            let n = (h / 24.0).round();
            if opening {
                t!("common.since_started.days_opening", engine = engine, n = n, days = format::digits(format!("{n}")))
            } else {
                t!("common.since_started.days", engine = engine, n = n, days = format::digits(format!("{n}")))
            }
        }
        (Some(h), opening) if h >= 1.5 => {
            let n = h.round();
            if opening {
                t!("common.since_started.hours_opening", engine = engine, n = n, hours = format::digits(format!("{n}")))
            } else {
                t!("common.since_started.hours", engine = engine, n = n, hours = format::digits(format!("{n}")))
            }
        }
        (Some(h), opening) => {
            let n = (h * 60.0).round().max(1.0);
            if opening {
                t!(
                    "common.since_started.minutes_opening",
                    engine = engine,
                    n = n,
                    minutes = format::digits(format!("{n}"))
                )
            } else {
                t!("common.since_started.minutes", engine = engine, n = n, minutes = format::digits(format!("{n}")))
            }
        }
        (None, false) => t!("common.since_started.unknown", engine = engine),
        (None, true) => t!("common.since_started.unknown_opening", engine = engine),
    }
}
