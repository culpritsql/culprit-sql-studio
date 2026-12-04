use crate::checks::pressure::*;
use culprit_core::SnapshotDraft as Snapshot;
use culprit_model::Severity;
use culprit_model::finding::Confidence;

pub(crate) fn threadpool_pressure(snapshot: &Snapshot, access: EngineAccess) -> Vec<WorkerPressure> {
    if access.id() != culprit_core::engine_ids::MSSQL {
        return Vec::new();
    }
    let waiting = pressure(snapshot)
        .and_then(|p| p.signal(culprit_core::signal_id::THREADPOOL_WAITING))
        .map(|s| s.value)
        .unwrap_or(0.0);
    let hours = counter_hours(snapshot);
    let total = signal(snapshot, culprit_core::signal_id::THREADPOOL_WAIT_MS);
    let per_hour = total.zip(hours).map(|(t, h)| t / h);
    let database_history = snapshot.server.on(culprit_core::Platform::AzureSqlDatabase)
        || app_queries_in(snapshot, access).any(|q| {
            q.observed_wait_ms(culprit_core::telemetry::WaitClass::Workers).is_some_and(|wait_ms| wait_ms >= MINUTE_MS)
        });
    let history = database_history && per_hour.is_some_and(|p| p >= 10_000.0);
    if waiting <= 0.0 && !history {
        return Vec::new();
    }
    vec![WorkerPressure::Threadpool {
        waiting,
        total,
        per_hour,
        history,
        severity: if waiting >= 5.0 && history {
            Severity::High
        } else if waiting >= 5.0 || (history && per_hour.is_some_and(|p| p >= MINUTE_MS)) {
            Severity::Medium
        } else {
            Severity::Low
        },
        confidence: match (history, waiting > 0.0) {
            (true, true) => Confidence::High,
            (true, false) => Confidence::Medium,
            _ => Confidence::Low,
        },
    }]
}
