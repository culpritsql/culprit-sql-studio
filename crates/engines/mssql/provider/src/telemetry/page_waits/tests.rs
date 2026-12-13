use super::*;
mod holders;
mod writers;
use crate::{
    activity::page_targets::tests::{context, page_wait, reader, reader_with_native, successful_replies},
    conn::Pool,
    resources::test_support::{FakeRead, replace},
    telemetry::page_population,
    value::Val,
};
use culprit_model::SourceState;
use culprit_mssql_knowledge::request_work::page_waits::{
    PageIndexOperationRelation, PageIndexOperations, PageWaitRequestState, PageWaitResolution,
    capture::{ActivityRequestSelector, PagePopulation, PageWaitLookup},
};
use culprit_protocol::{NativeReadContext, SourceShutdown, request_work::RequestOrigin};
use std::sync::Arc;

pub(super) async fn native_wait_lookup() -> (NativeReadContext, PageWaitLookup) {
    let mut probe = page_population::from_reader(
        reader(successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")])),
        PagePopulation::Database,
    );
    let captured = probe.observe().await.unwrap();
    let _ = probe.close().await;
    let obs = &captured.snapshot.observations[0];
    let wait = obs.request.wait.as_ref().unwrap();
    let origin = RequestOrigin {
        target: &captured.context.target,
        partition: &captured.context.partition,
        database_writable: captured.context.database_writable,
        observed_at: &captured.context.observed_until,
        actor: &obs.request.key,
        statement_identity: obs.request.statement_identity.as_ref().unwrap(),
    }
    .into_owned();
    let lookup = PageWaitLookup {
        origin,
        epoch: captured.context.partition.native_epoch().unwrap().to_owned(),
        query_hash: obs.request.query_hash.clone(),
        wait_type: wait.native_type.clone().unwrap(),
        resource: wait.identified_resources[0].clone(),
    };
    (captured.context, lookup)
}

#[tokio::test]
async fn unavailable_task_visibility_keeps_frozen_coordinator_rows_and_empty_scope_partial() {
    for present in [true, false] {
        let mut replies = if present {
            successful_replies(vec![replace(
                &page_wait(42, "PAGELATCH_EX", "7:1:4144"),
                &[("task_visibility", Val::Bool(false))],
            )])
        } else {
            let empty = replace(&context(), &[("task_visibility", Val::Bool(false))]);
            vec![Ok(vec![context()]), Ok(vec![empty]), Ok(vec![context()])]
        };
        replies.push(Ok(vec![context()]));
        let mut source = page_population::from_reader(reader(replies), PagePopulation::Database);
        let captured = source.observe().await.unwrap();
        assert_eq!(captured.snapshot.observations.len(), usize::from(present));
        assert!(captured.task_visibility_unavailable);
        if present {
            let row = &captured.snapshot.observations[0];
            assert!(row.task_wait.is_none());
            assert_eq!(row.resolution, PageWaitResolution::ObservedAtBothBounds);
        }
        assert!(source.verify().await.unwrap());
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn focused_factory_is_lazy_and_preserves_stricter_caller_bounds() {
    let (_, lookup) = native_wait_lookup().await;
    let strict =
        CollectionBudget { max_queries: 2, statement_timeout_ms: 50, total_timeout_ms: 100, ..Default::default() };
    let bounded = focused_budget(&strict);
    assert_eq!(bounded.max_snapshot_rows, 1);
    assert_eq!(bounded.page_rows, 1);
    assert_eq!(bounded.max_queries, 2);
    assert_eq!(bounded.statement_timeout_ms, 50);
    assert_eq!(bounded.total_timeout_ms, 100);
    let source = page_population::open(
        Arc::new(Pool::new(tiberius::Config::new(), None)),
        PagePopulation::Focused { lookup: Box::new(lookup), shared: None },
        &bounded,
        "fixture.invalid".into(),
        1433,
        None,
    )
    .unwrap();
    assert_eq!(source.query_count(), 0);
}

#[tokio::test]
async fn disappeared_focus_remains_a_published_typed_outcome() {
    let (_, lookup) = native_wait_lookup().await;
    let mut source = page_population::from_reader(
        reader(vec![Ok(vec![context()]), Ok(vec![context()]), Ok(vec![context()]), Ok(vec![context()])]),
        PagePopulation::Focused { lookup: Box::new(lookup), shared: None },
    );
    let captured = source.observe().await.unwrap();
    assert!(captured.snapshot.observations.is_empty());
    assert_eq!(captured.focus.as_ref().unwrap().request, PageWaitRequestState::Missing);
    assert_eq!(source.query_count(), 3);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn focused_page_rows_have_exact_target_and_statement_identity() {
    let (_, lookup) = native_wait_lookup().await;
    let mut supplied = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
    supplied.push(Ok(vec![context()]));
    let mut source = page_population::from_reader(
        reader(supplied),
        PagePopulation::Focused { lookup: Box::new(lookup), shared: None },
    );
    let captured = source.observe().await.unwrap();
    assert_eq!(captured.snapshot.observations.len(), 1);
    let page = &captured.snapshot.observations[0];
    assert!(page.is_valid());
    assert!(page.target.is_some());
    assert_eq!(page.statement_identity.as_ref(), page.request.statement_identity.as_ref());
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_retired_focused_native_request_preserves_unconfirmed_close() {
    let (_, lookup) = native_wait_lookup().await;
    let mut native = FakeRead::new(vec![Ok(vec![context()])]).pause_on_query(2);
    native.shutdown = SourceShutdown::Unconfirmed;
    let mut source = page_population::from_reader(
        reader_with_native(native),
        PagePopulation::Focused { lookup: Box::new(lookup), shared: None },
    );
    assert!(tokio::time::timeout(std::time::Duration::from_millis(5), source.observe()).await.is_err());
    assert_eq!(source.query_count(), 2);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(source.query_count(), 2);
}

#[test]
fn public_page_factory_clamps_both_native_and_frozen_budgets_before_any_native_work() {
    for strict in [false, true] {
        let requested = if strict {
            CollectionBudget {
                max_snapshot_rows: 3,
                page_rows: 2,
                max_queries: 4,
                max_sql_bytes: 2048,
                statement_timeout_ms: 125,
                total_timeout_ms: 500,
                ..Default::default()
            }
        } else {
            CollectionBudget::default()
        };
        let bounded = bounded_budget(&requested);
        assert_eq!(bounded.max_queries, if strict { 4 } else { 19 });
        assert_eq!(bounded.statement_timeout_ms, if strict { 125 } else { 1000 });
        assert_eq!(bounded.total_timeout_ms, if strict { 500 } else { 5000 });
        assert_eq!(bounded.max_sql_bytes, if strict { 2048 } else { 16 * 1024 });
        assert_eq!(bounded.max_snapshot_rows, if strict { 3 } else { 65 });
        assert_eq!(bounded.page_rows, if strict { 2 } else { 64 });
        assert!(bounded.validate().is_ok());
        let source = page_population::open(
            Arc::new(Pool::new(tiberius::Config::new(), None)),
            PagePopulation::Database,
            &requested,
            "fixture.invalid".into(),
            1433,
            None,
        )
        .unwrap();
        assert_eq!(source.query_count(), 0);
        assert_eq!(requested.total_timeout_ms, if strict { 500 } else { 60_000 });
    }
    let invalid = CollectionBudget { page_rows: 0, ..CollectionBudget::default() };
    assert!(
        page_population::open(
            Arc::new(Pool::new(tiberius::Config::new(), None)),
            PagePopulation::Database,
            &invalid,
            "fixture.invalid".into(),
            1433,
            None,
        )
        .is_err()
    );
}

#[tokio::test]
async fn explicit_page_dataset_captures_the_same_waiters_targets_and_redacted_sql_then_rechecks_authority() {
    let mut replies = successful_replies(vec![
        page_wait(42, "PAGELATCH_EX", "7:1:4144"),
        page_wait(43, "PAGEIOLATCH_SH", "7:1:4144"),
    ]);
    replies.push(Ok(vec![context()]));
    let mut source = page_population::from_reader(reader(replies), PagePopulation::Database);
    let captured = source.observe().await.unwrap();
    assert_eq!(captured.snapshot.observations.len(), 2);
    assert_eq!(source.query_count(), 10);
    for row in &captured.snapshot.observations {
        assert!(row.is_valid());
        assert_eq!(row.resolution, PageWaitResolution::ObservedAtBothBounds);
        assert_eq!(row.request.client.as_ref().unwrap().application.as_deref(), Some("app"));
        assert!(!format!("{row:?}").contains("private-page-canary"));
    }
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn source_changes_after_frozen_page_delivery_cannot_verify_the_capture() {
    let mut replies = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
    replies.push(Ok(vec![replace(&context(), &[("physical_incarnation", Val::Text("replacement".into()))])]));
    let mut source = page_population::from_reader(reader(replies), PagePopulation::Database);
    source.observe().await.unwrap();
    assert!(!source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn scans_and_frozen_collection_produce_the_same_exact_index_point_and_qualification() {
    let rows = vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")];
    let mut scan_reader = reader(crate::activity::page_targets::tests::index_operations::replies(rows.clone()));
    let (scan, coverage) =
        culprit_mssql_knowledge::scan::areas::page_waits::collect_from(&mut scan_reader, false).await;
    let scan = scan.unwrap();
    assert_eq!(coverage.outcomes()[0].state, SourceState::Partial);
    assert_eq!(crate::activity::memory::tests::closed(&scan_reader), 1);
    let mut supplied = crate::activity::page_targets::tests::index_operations::replies(rows);
    supplied.push(Ok(vec![context()]));
    let mut source = page_population::from_reader(reader(supplied), PagePopulation::Database);
    let captured = source.observe().await.unwrap();
    let point = &captured.snapshot.observations[0];
    assert_eq!(*point, scan.observations[0]);
    assert!(matches!(
        point.index_operations,
        Some(PageIndexOperations::Observed { relation: PageIndexOperationRelation::CheckedTarget, .. })
    ));
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn outer_caller_timeout_cannot_turn_unconfirmed_native_shutdown_into_a_verified_capture() {
    let native = crate::activity::page_targets::tests::index_operations::paused_point_reader();
    let mut source = page_population::from_reader(native, PagePopulation::Database);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(5), source.observe()).await.is_err());
    let queries = source.query_count();
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), queries, "no authority recheck after a closed uncertain native owner");
}

#[tokio::test]
async fn original_page_source_retains_only_the_already_read_native_database_role_without_more_queries() {
    for (value, expected) in
        [(Val::Text("READ_WRITE".into()), Some(true)), (Val::Text("READ_ONLY".into()), Some(false)), (Val::Null, None)]
    {
        let native = replace(&context(), &[("updateability", value)]);
        let replies =
            vec![Ok(vec![native.clone()]), Ok(vec![native.clone()]), Ok(vec![native.clone()]), Ok(vec![native])];
        let mut source = page_population::from_reader(reader(replies), PagePopulation::Database);
        assert_eq!(source.query_count(), 0);
        let captured = source.observe().await.unwrap_or_else(|error| {
            panic!("empty native role {expected:?}, queries {}: {error:?}", source.query_count())
        });
        assert_eq!(captured.context.database_writable, expected);
        assert!(captured.snapshot.observations.is_empty());
        assert_eq!(source.query_count(), 3);
        assert_eq!(source.verify().await.unwrap(), expected.is_some());
        assert_eq!(source.query_count(), 4, "only the original final guard owns one existing query");
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn original_mapped_page_body_and_its_native_role_share_the_existing_final_guard_and_close() {
    let mut replies = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
    replies.push(Ok(vec![context()]));
    let mut source = page_population::from_reader(reader(replies), PagePopulation::Database);
    let captured = source.observe().await.unwrap();
    assert_eq!(captured.context.database_writable, Some(true));
    assert_eq!(captured.snapshot.observations.len(), 1);
    assert_eq!(source.query_count(), 10);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 11);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn paired_task_population_runs_in_the_same_reader_without_more_native_calls() {
    let (original, lookup) = native_wait_lookup().await;
    let origin = lookup.origin.as_origin();
    let population = PagePopulation::Paired {
        original: Box::new(original),
        requests: vec![ActivityRequestSelector {
            key: origin.actor.clone(),
            statement_identity: origin.statement_identity.clone(),
        }],
    };
    let mut source = page_population::from_reader(reader((0..4).map(|_| Ok(vec![context()])).collect()), population);
    assert_eq!(source.query_count(), 0);
    let captured = source.observe().await.unwrap();
    assert!(captured.snapshot.observations.is_empty());
    assert_eq!(source.query_count(), 3);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn known_empty_native_population_completes_with_four_queries() {
    let mut owner =
        page_population::from_reader(reader((0..4).map(|_| Ok(vec![context()])).collect()), PagePopulation::Database);
    let captured = owner.observe().await.unwrap();
    assert!(captured.snapshot.observations.is_empty());
    assert_eq!(owner.query_count(), 3);
    assert!(owner.verify().await.unwrap());
    assert_eq!(owner.query_count(), 4);
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}
