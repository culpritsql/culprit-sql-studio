use super::support::*;
use culprit_model::coverage::{SourceState, StateSourceCoverage};
use culprit_model::error_detail::CollectionStop;
use futures_util::FutureExt;

#[tokio::test]
#[ignore = "requires the explicit nonce-owned PostgreSQL primary/standby topology"]
async fn a_query_limit_ends_the_real_replication_capture_and_a_row_limit_leaves_its_sources_incomplete() {
    run_case(|fixture| {
        async move {
            let specification = fixture.primary_spec.copy_with_credentials();
            let mut queries = request();
            queries.budget.max_queries = 3;
            fixture.stopped_capture(&specification, queries, CollectionStop::QueryLimit, false).await;
            let limits = culprit_protocol::CollectionBudget { max_snapshot_rows: 1, ..request().budget };
            let (manifest, records) = fixture.capture_first_rows(&specification, limits).await;
            assert_eq!(records.len(), 1);
            let snapshot = manifest.description.as_ref().unwrap().observation.snapshot().unwrap();
            // One statement reads all sources, so each of them can lack rows. None of them was refused or is empty.
            let sources = &snapshot.sources;
            let lacks_rows =
                |source: &StateSourceCoverage| source.state == SourceState::Partial && source.error_code.is_none();
            assert!(!sources.is_empty() && sources.iter().all(lacks_rows), "{sources:?}");
            let has_more = |source: &&StateSourceCoverage| source.stopped == Some(CollectionStop::RowLimit);
            assert_eq!(sources.iter().filter(has_more).count(), 1, "one row didn't fit: {sources:?}");
            assert!(
                sources.iter().all(|source| has_more(&source) != source.unknown_rest),
                "each says why: {sources:?}"
            );
        }
        .boxed_local()
    })
    .await;
}

#[tokio::test]
#[ignore = "requires the explicit nonce-owned PostgreSQL primary/standby topology"]
async fn cancellation_after_a_real_native_page_closes_once_without_admitting_a_final_recheck() {
    run_case(|fixture| {
        async move {
            let specification = fixture.primary_spec.copy_with_credentials();
            fixture.stopped_capture(&specification, request(), CollectionStop::Cancelled, true).await;
        }
        .boxed_local()
    })
    .await;
}
