//! Bind SQL Server's two retained cleanup families to the native snapshot.
use crate::facts::EngineFact;
pub type CleanupSnapshot = culprit_mssql::operations::transactions::CleanupSnapshot<crate::Observation>;

impl culprit_mssql::operations::transactions::CleanupSample for crate::Observation {
    fn is_cleanup_sample(&self) -> bool {
        matches!(self.body.engine_fact(), Some(EngineFact::Mssql(_))) && self.cleanup_finding().is_some()
    }
}
#[cfg(test)]
mod tests;
