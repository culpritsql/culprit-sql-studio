//! Separate native maintenance and blocking reads retain their own evidence and never reconstruct an old owner.

use crate::telemetry::*;
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::ObservationBounds};
pub type MaintenanceBlockingReport = culprit_protocol::reports::blocking::MaintenanceBlockingReport<
    crate::blocking::NativeLockEvidence,
    culprit_postgres_knowledge::family::maintenance_command::MaintenanceCommand,
    culprit_postgres_knowledge::maintenance_progress::PostgresIndexBuildWait,
    crate::MetadataQueueReport,
    crate::OutputBlockingReport,
>;

/// Structural linkage only: callers authenticate both source descriptors and their original receipts separately.
/// Native read bounds establish order; collector or delivery timestamps cannot replace them.
pub fn maintenance_blocking_focus<'a>(
    maintenance: &'a CollectionDescription,
    blocking: &CollectionDescription,
) -> Result<&'a ActivityRequestFocus> {
    let Some((earlier, progress)) = maintenance.observation.maintenance_progress_result() else {
        return Err(invalid());
    };
    let Some((later, closure)) = blocking.observation.focused_blocking_result() else {
        return Err(invalid());
    };
    let original = progress.focus.as_deref().ok_or_else(invalid)?;
    if !maintenance.observation.covers_request()
        || !blocking.observation.covers_request()
        || !maintenance.partition_is_consistent()
        || !blocking.partition_is_consistent()
        || !progress.is_valid_source(maintenance, earlier)
        || !closure.is_valid_source(blocking, later)
        || original != &closure.focus
        || maintenance.target.telemetry_id()? != blocking.target.telemetry_id()?
        || maintenance.partition != blocking.partition
        || progress.database_writable != later.database_writable
        || ObservationBounds::new(&earlier.observed_until, &later.at).is_none()
    {
        return Err(invalid());
    }
    Ok(original)
}

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
