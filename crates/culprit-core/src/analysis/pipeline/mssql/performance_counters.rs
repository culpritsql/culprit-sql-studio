use crate::SnapshotDraft as Snapshot;
use crate::{PerformanceCounterReport, telemetry::RecordedPerformanceCounters};
use culprit_mssql_portable::reports::performance::PerformanceCounterPopulation;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
    engine: culprit_model::engine_access::EngineAccess,
) -> Vec<PerformanceCounterReport> {
    let shared = match crate::analysis::performance_counters::explain_snapshot_in(snapshot, engine) {
        Ok(report) => report,
        Err(_) => {
            let reason = culprit_model::message!("view.performance_counters.invalid");
            snapshot.record_unavailable_evidence(crate::source_id::PERFORMANCE_COUNTERS, reason.clone());
            Some(crate::analysis::performance_counters::unavailable(
                PerformanceCounterPopulation::SharedServer,
                &reason,
            ))
        }
    };
    let mut reports = shared.into_iter().collect::<Vec<_>>();
    if let Some(recorded) = crate::facts::mssql::database_performance_counters_mut(snapshot) {
        let report = match crate::analysis::performance_counters::explain_recorded(recorded, engine) {
            Ok(report) => report,
            Err(_) => {
                // A foreign/edited original cannot change the separate shared source outcome.
                let reason = culprit_model::message!("view.performance_counters.invalid");
                let report = crate::analysis::performance_counters::unavailable(
                    PerformanceCounterPopulation::SelectedDatabase,
                    &reason,
                );
                *recorded = RecordedPerformanceCounters::Unavailable { reason };
                report
            }
        };
        reports.push(report);
    }
    reports
}
