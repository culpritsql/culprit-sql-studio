//! Attach the owner's interpretation to the concrete native read.
use super::*;

impl YugabyteFact {
    pub(crate) fn maintenance_point(&self) -> Option<&YsqlMaintenanceProgressObservation> {
        match self {
            Self::MaintenanceProgress(row) => Some(row),
            _ => None,
        }
    }

    pub(crate) fn maintenance_progress_entry(&self) -> culprit_model::Result<crate::MaintenanceProgressEntry> {
        use culprit_model::{Error, locate_error, t};
        let row = self
            .maintenance_point()
            .ok_or_else(|| locate_error!(Error::invalid(t!("view.maintenance_progress.invalid"))))?;
        let key = row.key()?;
        let (explanation, metrics) = culprit_yugabyte_knowledge::maintenance_progress::explain_work(&row.progress);
        Ok(crate::analysis::maintenance_progress::build_entry(
            key,
            row.actor.clone(),
            row.database_oid.clone(),
            row.relation_reference(),
            row.index_reference(),
            row.command,
            row.phase.clone(),
            None,
            None,
            explanation,
            metrics,
        ))
    }
}
