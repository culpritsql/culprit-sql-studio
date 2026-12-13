//! Retained native progress uses its own coverage and cannot acquire a workload or another database's identity.
use super::{admit_explanation, t};
use crate::SnapshotDraft as Snapshot;

pub(super) fn explain(snapshot: &mut Snapshot) -> Option<crate::MaintenanceProgressReport> {
    let captured = snapshot.maintenance_progress()?;
    let source_id = captured.source.clone();
    let result = if captured.context.target.engine() == snapshot.server.engine.clone()
        && captured.context.target.database().is_some_and(|database| database.database == snapshot.server.database)
    {
        crate::analysis::maintenance_progress::explain(captured, true)
    } else {
        Err(culprit_model::error::Error::invalid(t!("view.maintenance_progress.invalid")))
    };
    admit_explanation(snapshot, source_id, culprit_model::message!("view.maintenance_progress.invalid"), result)
}
