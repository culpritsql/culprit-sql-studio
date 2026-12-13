//! Bind SQL Server's two retained cleanup families to the native snapshot.
use crate::facts::CleanupObservation;
pub type CleanupSnapshot = culprit_mssql::operations::transactions::CleanupSnapshot<crate::Observation>;

impl culprit_mssql::operations::transactions::CleanupSample for crate::Observation {
    fn is_cleanup_sample(&self) -> bool {
        matches!(
            self.body.cleanup_observation(),
            Some(CleanupObservation::Horizon(_) | CleanupObservation::VersionStore(_))
        )
    }
}
#[cfg(test)]
mod tests;
