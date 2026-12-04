//! YSQL maintenance-progress interpretation.

use crate::analysis::views::maintenance_progress::{build_entry, phase_metrics};
use crate::{
    MaintenanceProgressEntry, Observation, ObservationBody,
    facts::{EngineFact, YugabyteFact},
    telemetry::*,
};
use culprit_model::{Result, key, t};

pub(crate) fn snapshot_limitations(observations: &[Observation], limitations: &mut Vec<String>) {
    if observations.iter().any(|row| {
        matches!(row.body, ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::MaintenanceProgress(_))))
    }) {
        limitations.push(t!("view.maintenance_progress.limit.ysql"));
    }
}

pub(crate) fn fits_source_scope(body: &ObservationBody, source: &CollectionDescription) -> Option<bool> {
    match body {
        ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::MaintenanceProgress(row))) => {
            Some(row.fits_source_scope(source))
        }
        _ => None,
    }
}

pub(crate) fn try_entry(body: &ObservationBody) -> Option<Result<MaintenanceProgressEntry>> {
    let ObservationBody::Engine(EngineFact::Yugabyte(YugabyteFact::MaintenanceProgress(row))) = body else {
        return None;
    };
    Some(row.key().map(|observation_key| {
        let p = &row.progress;
        build_entry(
            observation_key,
            row.actor.clone(),
            row.database_oid.clone(),
            row.relation_reference(),
            row.index_reference(),
            row.command,
            row.phase.clone(),
            None,
            None,
            t!("view.maintenance_progress.entry.ysql"),
            phase_metrics([
                (key!("view.maintenance_progress.metric.ysql_done"), &p.tuples_done),
                (key!("view.maintenance_progress.metric.ysql_estimate"), &p.tuples_total_estimate),
            ]),
        )
    }))
}
