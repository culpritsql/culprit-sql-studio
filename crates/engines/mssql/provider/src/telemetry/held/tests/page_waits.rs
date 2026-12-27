use super::*;
mod holders;
pub(super) mod script;
mod writers;
use crate::resources::test_support::{FakeRead, replace};
use crate::value::Val;
use culprit_model::{ErrorCode, SourceState, t};
use culprit_mssql_knowledge::activity::reads::held::page_targets::fixture::{
    context, header, one_look, page_wait, reader, reader_with_native, successful_replies,
};
use culprit_mssql_knowledge::activity::reads::held::page_targets::task_waits::fixture::{replies, task_row};
use culprit_mssql_knowledge::activity::reads::visibility::missing_right;
use culprit_mssql_knowledge::request_work::page_waits::{
    PageIndexOperationRelation, PageIndexOperations, PageWaitRequestState, PageWaitResolution, UnreadTasks,
    capture::{ActivityRequestSelector, PagePopulation, PagePopulationRead, PageWaitLookup},
};
use culprit_mssql_knowledge::session::scripted::refusal;
use culprit_protocol::{NativeReadContext, request_work::NativeRequestOrigin};

pub(super) async fn native_wait_lookup() -> (NativeReadContext, PageWaitLookup) {
    let mut probe = Reader::new(
        reader(successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")])),
        PagePopulation::Database,
    );
    let captured = probe.observe().await.unwrap();
    let _ = probe.close().await;
    let lookup = wait_lookup(&captured);
    (captured.context, lookup)
}

pub(super) fn wait_lookup(captured: &PagePopulationRead) -> PageWaitLookup {
    let page = &captured.snapshot.observations[0];
    let wait = page.request.wait.as_ref().unwrap();
    PageWaitLookup {
        origin: origin(captured),
        epoch: captured.context.partition.native_epoch().unwrap().to_owned(),
        query_hash: page.request.query_hash.clone(),
        wait_type: wait.native_type.clone().unwrap(),
        resource: wait.identified_resources[0].clone(),
        ran: None,
    }
}

/// The request that waited for the first page.
fn origin(captured: &PagePopulationRead) -> NativeRequestOrigin {
    let page = &captured.snapshot.observations[0];
    RequestOrigin {
        target: &captured.context.target,
        partition: &captured.context.partition,
        database_writable: captured.context.database_writable,
        observed_at: &captured.context.observed_until,
        actor: &page.request.key,
        statement_identity: page.request.statement_identity.as_ref(),
        code: page.request.code.as_ref().map(|code| &code.identity),
    }
    .into_owned()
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
        let mut source = Reader::new(reader(replies), PagePopulation::Database);
        let captured = source.observe().await.unwrap();
        assert_eq!(captured.snapshot.observations.len(), usize::from(present));
        assert_eq!(captured.unread_tasks, Some(UnreadTasks::RightMissing));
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
    let bounded = bounded("mssql.focused-page-wait", &strict);
    assert_eq!(bounded.max_snapshot_rows, 1);
    assert_eq!(bounded.page_rows, 1);
    assert_eq!(bounded.max_queries, 2);
    assert_eq!(bounded.statement_timeout_ms, 50);
    assert_eq!(bounded.total_timeout_ms, 100);
    let request = PagePopulation::Focused { lookup: Box::new(lookup), shared: None };
    let source = opened("mssql.focused-page-wait", request, &bounded).unwrap();
    assert_eq!(source.query_count(), 0);
}

#[tokio::test]
async fn disappeared_focus_remains_a_published_typed_outcome() {
    let (_, lookup) = native_wait_lookup().await;
    let mut replies = vec![Ok(vec![context()]), Ok(vec![context()])];
    replies.extend(one_look(header(0, 4144)));
    replies.extend([Ok(vec![context()]), Ok(vec![context()])]);
    let mut source = Reader::new(reader(replies), PagePopulation::Focused { lookup: Box::new(lookup), shared: None });
    let captured = source.observe().await.unwrap();
    assert!(captured.snapshot.observations.is_empty());
    let focus = captured.focus.as_ref().unwrap();
    assert_eq!(focus.request, PageWaitRequestState::Missing);
    let page = focus.page.as_ref().unwrap();
    assert_eq!(page.resolution, PageWaitResolution::ReadOnce);
    assert!(page.read.is_some());
    assert_eq!(source.query_count(), 5);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn focused_page_rows_have_exact_target_and_statement_identity() {
    let (_, lookup) = native_wait_lookup().await;
    let mut supplied = successful_replies(vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")]);
    supplied.push(Ok(vec![context()]));
    let mut source = Reader::new(reader(supplied), PagePopulation::Focused { lookup: Box::new(lookup), shared: None });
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
    let mut source =
        Reader::new(reader_with_native(native), PagePopulation::Focused { lookup: Box::new(lookup), shared: None });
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
        let bounded = bounded("mssql.page-wait-targets", &requested);
        assert_eq!(bounded.max_queries, if strict { 4 } else { 19 });
        assert_eq!(bounded.statement_timeout_ms, if strict { 125 } else { 1000 });
        assert_eq!(bounded.total_timeout_ms, if strict { 500 } else { 5000 });
        assert_eq!(bounded.max_sql_bytes, if strict { 2048 } else { 16 * 1024 });
        assert_eq!(bounded.max_snapshot_rows, if strict { 3 } else { 65 });
        assert_eq!(bounded.page_rows, if strict { 2 } else { 64 });
        assert!(bounded.validate().is_ok());
        let source = opened("mssql.page-wait-targets", PagePopulation::Database, &requested).unwrap();
        assert_eq!(source.query_count(), 0);
        assert_eq!(requested.total_timeout_ms, if strict { 500 } else { 60_000 });
    }
    let invalid = CollectionBudget { page_rows: 0, ..CollectionBudget::default() };
    assert!(opened("mssql.page-wait-targets", PagePopulation::Database, &invalid).is_err());
}

#[tokio::test]
async fn explicit_page_dataset_captures_the_same_waiters_targets_and_redacted_sql_then_rechecks_authority() {
    let mut replies = successful_replies(vec![
        page_wait(42, "PAGELATCH_EX", "7:1:4144"),
        page_wait(43, "PAGEIOLATCH_SH", "7:1:4144"),
    ]);
    replies.push(Ok(vec![context()]));
    let mut source = Reader::new(reader(replies), PagePopulation::Database);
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
    let mut source = Reader::new(reader(replies), PagePopulation::Database);
    source.observe().await.unwrap();
    assert!(!source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn scans_and_frozen_collection_produce_the_same_exact_index_point_and_qualification() {
    let rows = vec![page_wait(42, "PAGELATCH_EX", "7:1:4144")];
    let mut scan_reader =
        reader(culprit_mssql_knowledge::activity::reads::held::page_targets::fixture::replies(rows.clone()));
    let (scan, coverage) =
        culprit_mssql_knowledge::scan::areas::page_waits::collect_from(&mut scan_reader, false).await;
    let scan = scan.unwrap();
    assert_eq!(coverage.outcomes()[0].state, SourceState::Partial);
    assert_eq!(culprit_mssql_knowledge::activity::reads::held::memory::fixture::closed(&scan_reader), 1);
    let mut supplied = culprit_mssql_knowledge::activity::reads::held::page_targets::fixture::replies(rows);
    supplied.push(Ok(vec![context()]));
    let mut source = Reader::new(reader(supplied), PagePopulation::Database);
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
    let mut source = Reader::new(native, PagePopulation::Database);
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
        let mut source = Reader::new(reader(replies), PagePopulation::Database);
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
    let mut source = Reader::new(reader(replies), PagePopulation::Database);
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
            statement_identity: origin.statement_identity.unwrap().clone(),
        }],
    };
    let mut source = Reader::new(reader((0..4).map(|_| Ok(vec![context()])).collect()), population);
    assert_eq!(source.query_count(), 0);
    let captured = source.observe().await.unwrap();
    assert!(captured.snapshot.observations.is_empty());
    assert_eq!(source.query_count(), 3);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

/// Only the question about the tasks of a known request needs that right. What the requests themselves show stays, and
/// so do the tasks that SQL Server shows without it.
#[tokio::test]
async fn a_login_that_may_not_see_tasks_is_refused_only_when_nothing_else_was_found() {
    let (original, lookup) = native_wait_lookup().await;
    let origin = lookup.origin.as_origin();
    let requests = vec![ActivityRequestSelector {
        key: origin.actor.clone(),
        statement_identity: origin.statement_identity.unwrap().clone(),
    }];
    let paired = || PagePopulation::Paired { original: Box::new(original.clone()), requests: requests.clone() };
    let hidden = |row: &culprit_mssql_knowledge::row::NativeRow| replace(row, &[("task_visibility", Val::Bool(false))]);
    let nothing = || vec![Ok(vec![context()]), Ok(vec![hidden(&context())]), Ok(vec![context()])];

    let mut source = Reader::new(reader(nothing()), paired());
    let refused = source.observe().await.err().unwrap();
    assert_eq!(refused.code, ErrorCode::PermissionDenied);
    assert_eq!(refused.message, t!("provider.mssql.page_tasks.visibility"));
    assert_eq!(refused.hint, Some(missing_right().render()));
    assert_eq!(source.query_count(), 2);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    // SQL Server says itself that it doesn't show them. Then the requests are asked for alone.
    let own = || successful_replies(vec![hidden(&page_wait(42, "PAGELATCH_EX", "7:1:4144"))]);
    let after_refusal = |mut replies: Vec<_>| {
        replies.insert(1, Err(refusal(ErrorCode::PermissionDenied, 300)));
        replies
    };
    let mut source = Reader::new(reader(after_refusal(nothing())), paired());
    let refused = source.observe().await.err().unwrap();
    assert_eq!(refused.code, ErrorCode::PermissionDenied);
    assert_ne!(refused.message, t!("provider.mssql.page_tasks.visibility"), "the server's own words");
    assert_eq!(refused.hint, Some(missing_right().render()));
    assert_eq!(source.query_count(), 3);
    for replies in [own(), after_refusal(own())] {
        let captured = Reader::new(reader(replies), paired()).observe().await.unwrap();
        assert_eq!(captured.snapshot.observations.len(), 1, "the request's own wait");
        assert!(captured.snapshot.observations[0].task_wait.is_none());
        assert_eq!(captured.unread_tasks, Some(UnreadTasks::RightMissing));
    }

    // Another error says nothing about the right, so nobody asks a second time.
    let failed = vec![Ok(vec![context()]), Err(refusal(ErrorCode::QueryFailed, 8623)), Ok(vec![hidden(&context())])];
    let mut source = Reader::new(reader(failed), paired());
    assert_eq!(source.observe().await.err().unwrap().code, ErrorCode::QueryFailed);
    assert_eq!(source.query_count(), 2);

    let everybody = Reader::new(reader(nothing()), PagePopulation::Database).observe().await.unwrap();
    assert!(everybody.snapshot.observations.is_empty());
    assert_eq!(everybody.unread_tasks, Some(UnreadTasks::RightMissing));

    let shown = replies(vec![hidden(&task_row("0000000000000101", 1))]);
    let captured = Reader::new(reader(shown), paired()).observe().await.unwrap();
    assert!(captured.snapshot.observations[0].task_wait.is_some());
    assert_eq!(captured.unread_tasks, Some(UnreadTasks::RightMissing), "there can be others");
}

#[tokio::test]
async fn known_empty_native_population_completes_with_four_queries() {
    let mut owner = Reader::new(reader((0..4).map(|_| Ok(vec![context()])).collect()), PagePopulation::Database);
    let captured = owner.observe().await.unwrap();
    assert!(captured.snapshot.observations.is_empty());
    assert_eq!(owner.query_count(), 3);
    assert!(owner.verify().await.unwrap());
    assert_eq!(owner.query_count(), 4);
    assert_eq!(owner.close().await, SourceShutdown::Quiescent);
}
