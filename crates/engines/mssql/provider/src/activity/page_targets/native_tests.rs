//! Native qualification only on owned loopback databases. Workloads exist solely inside nonce fixture databases.
#[cfg(feature = "native-test-support")]
pub(crate) mod ag_redo_blocking;
#[cfg(test)]
mod contention;
#[cfg(test)]
mod ending_request;
pub(crate) mod fixture;
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub(crate) mod late_text;
#[cfg(test)]
mod names_elsewhere;
#[cfg(feature = "native-test-support")]
pub(crate) mod output_retention;
#[cfg(feature = "native-test-support")]
pub(crate) mod owned_page;
#[cfg(feature = "native-test-support")]
pub(crate) mod parallel_operator_profile;
#[cfg(feature = "native-test-support")]
mod parallel_tasks;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod population_gate;
#[cfg(feature = "native-test-support")]
pub(crate) mod serial_input_profile;
#[cfg(test)]
mod shared_tempdb;
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) mod topology;
#[cfg(feature = "native-test-support")]
pub(crate) mod worker_starvation_native;
pub(crate) mod workload;
pub(crate) mod writers;
#[cfg(test)]
use super::*;
#[cfg(test)]
use crate::activity::{IdentityDetail, ReadOptions};
#[cfg(test)]
use culprit_mssql_knowledge::request_work::page_waits::MappedPageIdentity;
#[cfg(test)]
use culprit_protocol::SourceShutdown;

#[cfg(test)]
#[tokio::test]
#[ignore = "requires disposable loopback SQL Server and CULPRIT_MSSQL_SOURCE_TEST_PORT / CULPRIT_MSSQL_SOURCE_TEST_PASSWORD"]
async fn local_limited_header_projection_preserves_native_file_epoch_and_bounded_empty_capture() {
    fixture::run(|fixture| {
        Box::pin(async move {
            let port = fixture.port;
            let pool = fixture.pool.as_ref().unwrap().clone();
            let options = || ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint };
            let mut reader = crate::activity::open(pool.clone(), options(), "127.0.0.1".into(), port).unwrap();
            let initial = context::initial(&mut reader).await.unwrap();
            assert!(
                initial.unavailable().is_none(),
                "native mapping authority unavailable: {:?}",
                initial.unavailable()
            );
            let address = PageAddress { database: initial.authority.database_id, file: 1, page: 0 };
            let selected = BTreeSet::from([address]);
            let before = reader.page_headers(&selected, &initial).await.unwrap();
            let after = reader.page_headers(&selected, &initial).await.unwrap();
            let first = &before[&address];
            let last = &after[&address];
            assert!(address.matches(&first.header).unwrap());
            assert!(first.same_mapping(last));
            let target = mapped_target(&initial, last).unwrap();
            assert_eq!(target.identity_basis, PageTargetIdentityBasis::LocalDatabaseFileEpoch);
            assert!(target.is_valid());
            assert_eq!(target.header.page_id, 0);
            assert!(!target.file.id.is_empty());
            assert!(target.database.qualifiers.contains_key("instance_epoch"));
            assert!(reader.verify_page_wait_context(&PageWaitGuard::from_fixture(initial)).await.unwrap());
            assert_eq!(
                reader.query_count(),
                6,
                "two bounded page reads, three native context statements before and one after"
            );
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
            let mut quiet = crate::activity::open(pool.clone(), options(), "127.0.0.1".into(), port).unwrap();
            let capture = quiet.capture_page_wait_targets().await.unwrap();
            assert!(capture.snapshot.observations.is_empty());
            assert!(capture.snapshot.is_valid());
            assert_eq!(quiet.query_count(), 5, "empty request population must not read headers or SQL text");
            assert_eq!(quiet.close().await, SourceShutdown::Quiescent);
            drop(quiet);
            drop(reader);
            drop(pool);
            Ok(())
        })
    })
    .await;
}
