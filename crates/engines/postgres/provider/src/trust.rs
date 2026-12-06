//! PostgreSQL planner trust re-exports plus `pg_stat_statements` recorded-statement ownership.
pub use culprit_pgwire_host::trust::*;
pub(crate) mod recorded;

pub(crate) fn withheld(owners: &[String]) -> culprit_model::Error {
    use culprit_model::{Error, ErrorCode, message};
    Error::new(ErrorCode::PermissionDenied, message!("provider.postgres.plans.withheld", owners = owners.join(", ")))
        .with_hint(message!("provider.postgres.plans.monitoring_login"))
}

pub(crate) fn not_its_own() -> culprit_model::Error {
    use culprit_model::{Error, ErrorCode, message};
    Error::new(ErrorCode::PermissionDenied, message!("provider.postgres.plans.not_its_own"))
        .with_hint(message!("provider.postgres.plans.monitoring_login"))
}

#[cfg(any(test, feature = "native-test-support"))]
pub async fn begin(reader: &mut impl culprit_pgwire_host::QueryRead, elevated: bool) -> culprit_model::Result<()> {
    culprit_pgwire_host::trust::begin(reader, elevated, withheld).await
}
