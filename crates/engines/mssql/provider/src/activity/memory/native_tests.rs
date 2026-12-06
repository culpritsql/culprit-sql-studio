//! Fixture workload is nonce-owned and separate from the unchanged metadata reader's accounting.
#[cfg(test)]
use crate::activity::{IdentityDetail, ReadOptions};
#[cfg(test)]
use culprit_protocol::CollectionBudget;
use std::time::Duration;

mod actors;
#[cfg(test)]
mod drain;
pub(crate) mod fixture;
#[cfg(test)]
mod observations;
mod profile;
#[cfg(test)]
mod reservations;

const MAX_FIXTURE_REQUESTS: usize = 3;
const MAX_NATIVE_OBSERVATIONS: usize = 12;
const MAX_FIXTURE_MEMORY_KIB: u64 = 2 * 1024 * 1024;
const FIXTURE_ROWS: u32 = 10_000;
const SOURCE_QUERY_LIMIT: u32 = 9;
#[cfg(test)]
const SOURCE_ROW_LIMIT: u32 = 64;
const SETUP_TIMEOUT: Duration = Duration::from_secs(60);
const BODY_TIMEOUT: Duration = Duration::from_secs(180);
const SETTLEMENT_TIMEOUT: Duration = Duration::from_secs(60);
const CASE_TIMEOUT: Duration = Duration::from_secs(300);
pub(crate) const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const ACTOR_DRAIN_TIMEOUT: Duration = Duration::from_secs(20);
const OBSERVATION_INTERVAL: Duration = Duration::from_millis(100);
const WORKLOAD: &str = "SELECT id,payload FROM dbo.request_memory_fixture ORDER BY payload,id OPTION(MAXDOP 1,MIN_GRANT_PERCENT=55,MAX_GRANT_PERCENT=55)";

#[derive(Clone, Copy)]
enum Case {
    #[cfg(test)]
    Reservations,
    #[cfg(test)]
    DrainOutput,
    OriginalScalarGrant,
    #[cfg(test)]
    OriginalScalarCacheControl,
    #[cfg(test)]
    OriginalScalarSourcePhases,
}
impl Case {
    fn pool_memory(self) -> profile::PoolMemory {
        match self {
            Self::OriginalScalarGrant => profile::SCALAR_QUEUE_POOL_MEMORY,
            #[cfg(test)]
            _ => profile::STANDARD_POOL_MEMORY,
        }
    }

    fn diagnostic_only(self) -> bool {
        match self {
            #[cfg(test)]
            Self::OriginalScalarCacheControl | Self::OriginalScalarSourcePhases => true,
            _ => false,
        }
    }

    fn name(self) -> &'static str {
        match self {
            #[cfg(test)]
            Self::Reservations => "grant-reservations",
            #[cfg(test)]
            Self::DrainOutput => "grant-output-drain",
            Self::OriginalScalarGrant => "grant-original-scalar",
            #[cfg(test)]
            Self::OriginalScalarCacheControl => "grant-cache-no-collection",
            #[cfg(test)]
            Self::OriginalScalarSourcePhases => "grant-cache-source-phases",
        }
    }
}

#[cfg(test)]
fn options() -> ReadOptions {
    ReadOptions {
        budget: CollectionBudget {
            max_queries: SOURCE_QUERY_LIMIT,
            max_snapshot_rows: SOURCE_ROW_LIMIT,
            statement_timeout_ms: 3_000,
            total_timeout_ms: 10_000,
            ..Default::default()
        },
        identity: IdentityDetail::Endpoint,
    }
}

#[tokio::test]
#[ignore = "requires nonce-owned loopback SQL Server and fresh CULPRIT_NATIVE_COST_RECEIPT_DIR; at most three fixture sort actors; endpoint compatibility only, not production cost approval"]
async fn native_memory_grants_identify_current_reservation_holders_and_affected_waiters_without_plan_traversal() {
    Box::pin(fixture::run(Case::Reservations, |fixture| Box::pin(reservations::prove(fixture)))).await;
}

#[tokio::test]
#[ignore = "requires nonce-owned loopback SQL Server and fresh CULPRIT_NATIVE_COST_RECEIPT_DIR; same bounded sort and original holder drain only; twelve source points maximum; absent waiter rows never prove recovery"]
async fn draining_the_original_output_wait_holder_admits_the_same_native_waiter_without_replacement() {
    Box::pin(fixture::run(Case::DrainOutput, |fixture| Box::pin(drain::prove(fixture)))).await;
}

#[cfg(feature = "native-test-support")]
pub async fn run_scalar_grant_archive(
    mut archive: Box<impl crate::relational_inputs::native_tests::scalar::grant_archive::ScalarGrantArchive + 'static>,
) {
    fixture::run(Case::OriginalScalarGrant, move |fixture| {
        Box::pin(async move {
            crate::relational_inputs::native_tests::scalar::grant_archive::prove(fixture, archive.as_mut()).await
        })
    })
    .await;
}

#[tokio::test]
#[ignore = "explicit nonce-owned diagnostic only; exact cache selection before/after250ms with the same held stream and no memory collection; either observed outcome establishes no source cause or G3 acceptance"]
async fn exact_original_scalar_metadata_is_observed_without_memory_collection() {
    use crate::relational_inputs::native_tests::scalar::retained::grant_pressure;
    Box::pin(fixture::run(Case::OriginalScalarCacheControl, |fixture| {
        Box::pin(grant_pressure::cache_without_collection(fixture))
    }))
    .await;
}

#[tokio::test]
#[ignore = "explicit nonce-owned diagnostic only; real memory helper queries with separately charged original-cache observer after each; no source cost/grant/cache cause acceptance"]
async fn exact_original_scalar_metadata_is_observed_between_memory_source_phases() {
    use crate::relational_inputs::native_tests::scalar::retained::grant_pressure;
    Box::pin(fixture::run(Case::OriginalScalarSourcePhases, |fixture| {
        Box::pin(grant_pressure::source_phase_control(fixture))
    }))
    .await;
}
