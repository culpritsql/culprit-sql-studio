//! Delegate SQL Server phase-timing metrics to the owner's pure compilation helpers.
pub(super) use culprit_mssql::query_store::compilation::view::timing_metrics as metrics;

#[cfg(test)]
mod tests;
