use crate::SnapshotDraft as Snapshot;
use crate::telemetry::RecordedOperationalRead;
use culprit_mssql::resources::performance::report::{PerformanceCounterReport, unavailable};
use culprit_mssql_portable::reports::performance::PerformanceCounterPopulation;

pub(crate) fn explain(
    snapshot: &mut Snapshot,
    engine: culprit_model::engine_access::EngineAccess,
) -> Vec<PerformanceCounterReport> {
    let shared = match crate::analysis::performance_counters::explain_snapshot_in(snapshot, engine) {
        Ok(report) => report,
        Err(_) => {
            let reason = culprit_model::message!("view.performance_counters.invalid");
            snapshot.record_unavailable_evidence(
                culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id,
                reason.clone(),
            );
            Some(unavailable(PerformanceCounterPopulation::SharedServer, &reason))
        }
    };
    let mut reports = shared.into_iter().collect::<Vec<_>>();
    if let Some(recorded) = culprit_mssql::facts::scan::database_performance_counters_mut(snapshot) {
        let report = match crate::analysis::performance_counters::explain_recorded(recorded, engine) {
            Ok(report) => report,
            Err(_) => {
                // A foreign/edited original cannot change the separate shared source outcome.
                let reason = culprit_model::message!("view.performance_counters.invalid");
                let report = unavailable(PerformanceCounterPopulation::SelectedDatabase, &reason);
                *recorded = RecordedOperationalRead::Unavailable { reason };
                report
            }
        };
        reports.push(report);
    }
    reports
}
