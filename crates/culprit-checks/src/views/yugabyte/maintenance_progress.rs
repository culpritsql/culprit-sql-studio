//! YSQL maintenance-progress interpretation.

use crate::views::maintenance_progress::phase_metrics;
use culprit_core::{Metric, key, t, telemetry::*};

pub(crate) fn snapshot_limitations(observations: &[MaintenanceProgressObservation], limitations: &mut Vec<String>) {
    if observations.iter().any(|row| matches!(row.work, MaintenanceProgressWork::YsqlIndexBuild { .. })) {
        limitations.push(t!("view.maintenance_progress.limit.ysql"));
    }
}

pub(crate) fn try_explain_work(work: &MaintenanceProgressWork) -> Option<(String, Vec<Metric>)> {
    match work {
        MaintenanceProgressWork::YsqlIndexBuild { progress: p } => Some((
            t!("view.maintenance_progress.entry.ysql"),
            phase_metrics([
                (key!("view.maintenance_progress.metric.ysql_done"), &p.tuples_done),
                (key!("view.maintenance_progress.metric.ysql_estimate"), &p.tuples_total_estimate),
            ]),
        )),
        _ => None,
    }
}
