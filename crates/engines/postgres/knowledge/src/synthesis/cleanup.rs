//! PostgreSQL retained cleanup-horizon holder qualification.
use culprit_model::{ObservationBounds, Result, error_detail::DeliveryProblem, locate_error};

use crate::retention::RetentionObservation;

/// Verify that a retained PostgreSQL cleanup holder fits within `bounds` and belongs to `database`.
pub fn verify_retained_holder_bounds(
    bounds: &ObservationBounds,
    holder: &RetentionObservation,
    database: &str,
) -> Result<()> {
    if !bounds.contains(&holder.observed_at) || !holder.fits_database_capture(database) {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    }
    Ok(())
}
