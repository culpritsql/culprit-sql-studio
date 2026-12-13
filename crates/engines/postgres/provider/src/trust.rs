//! PostgreSQL planner trust and recorded-statement ownership on the selected session.
use culprit_pgwire::WireClient;
use culprit_pgwire_host::{
    BorrowedQuery,
    trust::{CATALOG_PATH, on_catalog},
};
use culprit_postgres_knowledge::family::session::elevated as elevated_read;
pub(crate) use culprit_postgres_knowledge::family::session::foreign_code;

pub(crate) async fn elevated(client: &WireClient) -> culprit_model::Result<bool> {
    on_catalog(&mut BorrowedQuery(client), crate::wire::POLICY.plan.elevated).await
}

pub(crate) async fn session_is_own(client: &WireClient, pid: i32) -> culprit_model::Result<bool> {
    on_catalog(&mut BorrowedQuery(client), |reader| {
        Box::pin(culprit_postgres_knowledge::family::session::session_is_own(reader, pid))
    })
    .await
}

pub(crate) mod recorded;

pub(crate) fn withheld(owners: &[String]) -> culprit_model::Error {
    use culprit_model::{Error, ErrorCode, message};
    Error::new(ErrorCode::PermissionDenied, message!("provider.pgwire.plans.withheld", owners = owners.join(", ")))
        .with_hint(message!("provider.pgwire.plans.monitoring_login"))
}

pub(crate) fn not_its_own() -> culprit_model::Error {
    use culprit_model::{Error, ErrorCode, message};
    Error::new(ErrorCode::PermissionDenied, message!("provider.pgwire.plans.not_its_own"))
        .with_hint(message!("provider.pgwire.plans.monitoring_login"))
}

#[cfg(any(test, feature = "native-test-support"))]
pub async fn begin(reader: &mut impl culprit_pgwire_host::QueryRead, elevated: bool) -> culprit_model::Result<()> {
    culprit_pgwire_host::trust::begin(reader, elevated, &crate::wire::POLICY.plan).await
}
