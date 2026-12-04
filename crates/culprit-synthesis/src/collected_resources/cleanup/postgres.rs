use super::*;
use culprit_model::locate_error;
pub(super) fn verify(rows: &[&culprit_core::Observation], bounds: &ObservationBounds, database: &str) -> Result<()> {
    for row in rows {
        match &row.body {
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                culprit_core::facts::PostgresFact::Retention(holder),
            )) if bounds.contains(&holder.observed_at) && holder.fits_database_capture(database) => {}
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Postgres(
                culprit_core::facts::PostgresFact::RetentionCoverage(_),
            )) => (),
            _ => return Err(locate_error!(invalid())),
        }
    }
    Ok(())
}
