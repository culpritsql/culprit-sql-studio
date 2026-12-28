//! The native worker-service queue, separate from configured connection slots.

use culprit_check_kit::worker_queue::WorkerQueue;
use culprit_model::{Severity, finding::Confidence};

/// How long a recorded wait must be before it ties the worker population to this database.
const QUALIFYING_WAIT_MS: f64 = 60_000.0;
const HISTORICAL_WAIT_MS_PER_HOUR: f64 = 10_000.0;
const ELEVATED_QUEUE: f64 = 5.0;

/// Instance-wide history needs a corresponding wait in this database's own work.
pub fn assess<'q, P: 'q, C: 'q, V: 'q, W: culprit_model::waits::RecordedWait + 'q>(
    server: &culprit_model::ServerInfo,
    pressure: &culprit_model::resources::Pressure,
    taken_at: &str,
    mut applications: impl Iterator<Item = &'q culprit_model::workload::QueryStat<P, C, V, W>>,
) -> Option<WorkerQueue> {
    use culprit_model::resources::signal_id;
    let waiting = pressure
        .signal(&culprit_model::MetricKey::from_static(signal_id::THREADPOOL_WAITING))
        .and_then(|signal| signal.current_database_queue())
        .unwrap_or(0.0);
    let waited =
        crate::resources::scan_pressure::signals::dated_wait(server, pressure, signal_id::THREADPOOL_WAIT_MS, taken_at);
    let per_hour = waited.map(|(total, hours)| total / hours);
    let history = per_hour.is_some_and(|rate| rate >= HISTORICAL_WAIT_MS_PER_HOUR)
        && (server.on(culprit_model::Platform::AzureSqlDatabase)
            || applications.any(|query| {
                query
                    .observed_wait_ms(culprit_model::waits::WaitClass::Workers)
                    .is_some_and(|wait_ms| wait_ms >= QUALIFYING_WAIT_MS)
            }));
    if waiting <= 0.0 && !history {
        return None;
    }
    Some(WorkerQueue {
        waiting,
        total: waited.map(|(total, _)| total),
        hours: waited.map(|(_, hours)| hours),
        per_hour,
        history,
        severity: if waiting >= ELEVATED_QUEUE && history {
            Severity::High
        } else if waiting >= ELEVATED_QUEUE || (history && per_hour.is_some_and(|rate| rate >= QUALIFYING_WAIT_MS)) {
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

pub fn words(queue: culprit_check_kit::worker_queue::WorkerQueue, engine: &str) -> culprit_check_kit::Words {
    use culprit_check_kit::{settings::uptime_words, worker_queue::seen_once};
    use culprit_model::{Fix, format, t};

    let culprit_check_kit::worker_queue::WorkerQueue { waiting, total, hours, per_hour, history, .. } = queue;
    let count = format::count(waiting);
    let title = if waiting > 0.0 {
        t!("check.worker_pressure.title.waiting", n = waiting, count = &count)
    } else {
        t!(
            "check.worker_pressure.title.waited",
            time = format::duration(total.unwrap_or(0.0)),
            since = uptime_words(hours, engine, false)
        )
    };
    let mut words = culprit_check_kit::Words { title, ..Default::default() };
    let mut parts = Vec::new();
    if history {
        parts.push(t!(
            "check.worker_pressure.summary.history",
            since = uptime_words(hours, engine, true),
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

impl<Request, Source, Row> culprit_check_kit::worker_queue::OwnPressure
    for crate::facts::MssqlFact<Request, Source, Row>
{
    fn refresh_resource_signals<Role>(
        samples: &[culprit_model::resources::ResourceSample<Role>],
        taken_at: &str,
        minutes: Option<u32>,
        signals: &mut Vec<culprit_model::resources::Signal>,
    ) {
        crate::pressure_checks::utilization::signals::refresh(samples, taken_at, minutes, signals);
    }

    fn worker_queue<'q, P: 'q, C: 'q, V: 'q, W: culprit_model::waits::RecordedWait + 'q>(
        server: &culprit_model::ServerInfo,
        pressure: &culprit_model::resources::Pressure,
        taken_at: &str,
        applications: impl Iterator<Item = &'q culprit_model::workload::QueryStat<P, C, V, W>>,
    ) -> Option<WorkerQueue> {
        assess(server, pressure, taken_at, applications)
    }
}

#[cfg(test)]
mod tests;
