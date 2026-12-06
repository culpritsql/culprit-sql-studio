use super::{ObservationBody, ObservationBounds, Result, invalid};
use crate::Observation;
use culprit_model::locate_error;

pub(super) trait RetainedHolderBounds {
    fn verify_retained_holders(&self, rows: &[&crate::Observation], database: &str) -> Result<()>;
}

impl RetainedHolderBounds for ObservationBounds {
    fn verify_retained_holders(&self, rows: &[&crate::Observation], database: &str) -> Result<()> {
        for row in rows {
            match &row.body {
                crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                    crate::facts::PostgresFact::Retention(holder),
                )) if self.contains(&holder.observed_at) && holder.fits_database_capture(database) => {}
                crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                    crate::facts::PostgresFact::RetentionCoverage(_),
                )) => (),
                _ => return Err(locate_error!(invalid())),
            }
        }
        Ok(())
    }
}
