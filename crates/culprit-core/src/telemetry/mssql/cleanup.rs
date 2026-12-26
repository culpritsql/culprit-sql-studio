//! Bind SQL Server's two retained cleanup families to the native snapshot.
pub type CleanupSnapshot = culprit_mssql::operations::transactions::CleanupSnapshot<crate::Observation>;

#[cfg(test)]
mod tests;
