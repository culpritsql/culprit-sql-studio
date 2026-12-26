//! The statement cache owner uses the original tagged dataset and host capture scope.
pub type StatementGrantSnapshot =
    culprit_mssql::plan_cache::grants::StatementGrantSnapshot<crate::telemetry::CollectionDescription>;

#[cfg(test)]
mod tests;
