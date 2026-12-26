//! The profile, the budget and the ownership of a read of one cache entry.
use super::{Captured, Scripted, given_by_core, scripted};
use crate::resources::test_support::{FakeRead, replace};
use crate::value::{Rec, Val};
use crate::{capture_budgets::bounded, read::ReadSession};
use culprit_model::{Counter, Result};
use culprit_mssql_knowledge::plan_cache::reads::cache_entry_memory::fixture::{AT, focus, native_rows};
use culprit_mssql_knowledge::{capture_recipes::CaptureRead, plan_cache::memory::CacheEntryMemoryFocus};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject, SourceShutdown};

fn replies(final_rows: Vec<Rec>, final_owner: Rec) -> Vec<crate::read::ReadResult<Vec<Rec>>> {
    let statement = crate::cached_statements::context(
        &culprit_mssql_knowledge::plan_cache::reads::cache_entry_memory::fixture::statement_row(0, 14),
    )
    .unwrap();
    vec![
        Ok(vec![culprit_mssql_knowledge::plan_cache::reads::grants::fixture::platform()]),
        Ok(vec![culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority(AT)]),
        Ok(native_rows()),
        Ok(final_rows),
        Ok(vec![Rec::of(&[
            ("plan_handle", Val::Text(statement.identity.plan_handle.for_the_server().unwrap().into())),
            ("sql_handle", Val::Text(statement.identity.sql_handle.for_the_server().unwrap().into())),
        ])]),
        Ok(vec![final_owner]),
    ]
}

const RECIPE: &str = "mssql.cache-entry-memory";

/// The entry belongs to the database of the grants' fixtures, so those answer for the server too.
pub(in crate::telemetry) async fn script(read: &CaptureRead) -> Vec<Captured> {
    let server = (
        "Azure SQL Database".to_owned(),
        replies(native_rows(), culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority(AT)),
    );
    let captured = super::capture(read, focus().await, &CollectionSubject::Database, server, |_| Vec::new()).await;
    vec![Captured { sources: given_by_core(read), ..captured }]
}

fn capture(
    io: FakeRead,
    focus: CacheEntryMemoryFocus,
    budget: &CollectionBudget,
) -> Result<Scripted<CacheEntryMemoryFocus>> {
    scripted(RECIPE, io, focus, &CollectionSubject::Database, budget, None)
}

#[tokio::test]
async fn explicit_valid_construction_is_lazy_and_absent_selectors_never_open_or_read() {
    let mut original = focus().await;
    let budget = CollectionBudget { page_rows: 1, ..CollectionBudget::default() };
    let mut source = capture(FakeRead::new(vec![]), original.clone(), &budget).unwrap();
    assert_eq!(source.query_count(), 0);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    original.statements.clear();
    assert!(capture(FakeRead::new(vec![]), original, &budget).is_err());
}

#[tokio::test]
async fn the_same_selected_reader_freezes_one_whole_entry_and_checks_ownership_before_completion() {
    let mut changed_metrics = native_rows();
    changed_metrics[3] =
        replace(&changed_metrics[3], &[("usecounts", Val::Int(100)), ("size_in_bytes", Val::Int(65536))]);
    let reader = FakeRead::new(replies(
        changed_metrics,
        culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority(AT),
    ));
    let mut source = capture(reader, focus().await, &CollectionBudget::default()).unwrap();
    let frame = source.observe().await.unwrap();
    assert_eq!(source.query_count(), 3);
    assert_eq!(frame.entries.len(), 1);
    let entry = &frame.entries[0];
    assert_eq!(entry.statements.len(), 2);
    assert_eq!(entry.size_bytes, Counter::new(32_768), "the original point is not overwritten by the recheck");
    assert_eq!(entry.lookup_count, Counter::new(1));
    assert!(source.verify().await.unwrap());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(source.query_count(), 6);
}

#[tokio::test]
async fn a_changed_member_epoch_role_or_native_clock_cannot_complete_the_point() {
    for (field, value) in [
        ("replica_id", Val::Text("11111111-2222-3333-4444-555555555555".into())),
        ("local_started_ticks", Val::Int(200)),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("observed_at", Val::Text("2020-01-01T05:59:59Z".into())),
    ] {
        let reader = FakeRead::new(replies(
            native_rows(),
            replace(&culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority(AT), &[(field, value)]),
        ));
        let mut source = capture(reader, focus().await, &CollectionBudget::default()).unwrap();
        source.observe().await.unwrap();
        let outcome = source.verify().await;
        if field == "observed_at" {
            assert_eq!(
                CollectionStop::from_error(&outcome.unwrap_err()),
                CollectionStop::InvalidPage,
                "a backwards native clock is malformed evidence, not a publishable point"
            );
        } else {
            assert!(!outcome.unwrap(), "{field}");
        }
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn an_original_known_role_or_future_point_is_checked_before_any_entry_lookup() {
    for future in [false, true] {
        let mut original = focus().await;
        if future {
            original.context.observed_until = "2020-01-01T06:00:01Z".into();
        } else {
            original.context.database_writable = Some(false);
        }
        let reader = FakeRead::new(vec![
            Ok(vec![culprit_mssql_knowledge::plan_cache::reads::grants::fixture::platform()]),
            Ok(vec![culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority(AT)]),
        ]);
        let mut source = capture(reader, original, &CollectionBudget::default()).unwrap();
        assert_eq!(CollectionStop::from_error(&source.observe().await.err().unwrap()), CollectionStop::SourceChanged);
        assert_eq!(source.query_count(), 2);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn unknown_original_role_stays_unknown_and_does_not_block_a_new_qualified_owner() {
    let mut original = focus().await;
    original.context.database_writable = None;
    let reader = FakeRead::new(replies(
        native_rows(),
        culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority(AT),
    ));
    let mut source = capture(reader, original, &CollectionBudget::default()).unwrap();
    let frame = source.observe().await.unwrap();
    assert_eq!(frame.focus.context.database_writable, None);
    assert!(source.verify().await.unwrap());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn altered_sql_handle_binding_or_cache_keys_stops_followup_reads_in_the_same_owner() {
    let original = focus().await;
    let mut changed = native_rows();
    changed[4] = replace(&changed[4], &[("attribute_value", Val::Text("252".into()))]);
    let reader =
        FakeRead::new(replies(changed, culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority(AT)));
    let mut source = capture(reader, original.clone(), &CollectionBudget::default()).unwrap();
    source.observe().await.unwrap();
    assert!(!source.verify().await.unwrap());
    assert_eq!(source.query_count(), 4, "no binding or authority I/O follows a changed native key");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut data = replies(native_rows(), culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority(AT));
    data[4] = Ok(vec![Rec::of(&[
        ("plan_handle", Val::Text(original.statements[0].identity.plan_handle.for_the_server().unwrap().into())),
        ("sql_handle", Val::Text("0x0304".into())),
    ])]);
    let mut source = capture(FakeRead::new(data), original, &CollectionBudget::default()).unwrap();
    source.observe().await.unwrap();
    assert_eq!(CollectionStop::from_error(&source.verify().await.unwrap_err()), CollectionStop::SourceChanged);
    assert_eq!(source.query_count(), 5, "no authority read follows a failed original plan binding");
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn caller_query_limits_survive_both_phases_and_uncertain_close_is_never_disguised() {
    let budget = CollectionBudget { max_queries: 3 + ReadSession::SESSION_SETUP_QUERIES, ..Default::default() };
    let reader = FakeRead::new(replies(
        native_rows(),
        culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority(AT),
    ));
    let mut source = capture(reader, focus().await, &budget).unwrap();
    source.observe().await.unwrap();
    assert_eq!(CollectionStop::from_error(&source.verify().await.unwrap_err()), CollectionStop::QueryLimit);
    assert_eq!(source.query_count(), 3);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);

    let mut reader = FakeRead::new(replies(
        native_rows(),
        culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority(AT),
    ))
    .pause_on_query(4);
    reader.shutdown = SourceShutdown::Unconfirmed;
    let mut source = capture(reader, focus().await, &CollectionBudget::default()).unwrap();
    source.observe().await.unwrap();
    let mut pending = Box::pin(source.verify());
    assert!(futures_util::poll!(pending.as_mut()).is_pending());
    drop(pending);
    assert_eq!(source.query_count(), 4);
    assert_eq!(source.close().await, SourceShutdown::Unconfirmed);
    assert_eq!(source.query_count(), 4);
}

#[tokio::test]
async fn collection_cache_clamping_reserves_setup_once_and_keeps_the_real_final_proof_boundary() {
    let original = focus().await;
    for total in [6, 7, 9, 10, 11] {
        let requested = CollectionBudget { max_queries: total, ..Default::default() };
        let budget = bounded(RECIPE, &requested);
        assert_eq!(budget.max_queries, total.min(10));
        assert_eq!(bounded(RECIPE, &budget), budget);
        let native = ReadSession::budget_after_setup(budget.clone()).unwrap();
        assert_eq!(native.max_queries, total.min(10) - ReadSession::SESSION_SETUP_QUERIES);
        let reader = FakeRead::new(replies(
            native_rows(),
            culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority(AT),
        ));
        let mut source = capture(reader, original.clone(), &requested).unwrap();
        let frame = source.observe().await.unwrap();
        assert_eq!(frame.entries.len(), 1);
        assert_eq!(frame.entries[0].statements.len(), 2);
        assert_eq!(frame.entries[0].size_bytes, Counter::new(32_768));
        let completion = source.verify().await;
        if total == 6 {
            assert_eq!(CollectionStop::from_error(&completion.unwrap_err()), CollectionStop::QueryLimit);
            assert_eq!(source.query_count(), 5);
        } else {
            assert!(completion.unwrap());
            assert_eq!(source.query_count(), 6, "the supported Azure owner has six actual reader operations");
        }
        assert!(source.query_count() + ReadSession::SESSION_SETUP_QUERIES <= budget.max_queries);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn failed_cache_retry_cannot_reuse_the_previous_binding_proof() {
    let reader = FakeRead::new(replies(
        native_rows(),
        culprit_mssql_knowledge::plan_cache::reads::grants::fixture::authority(AT),
    ));
    let budget = CollectionBudget { max_queries: 6 + ReadSession::SESSION_SETUP_QUERIES, ..Default::default() };
    let mut source = capture(reader, focus().await, &budget).unwrap();
    source.observe().await.unwrap();
    assert!(source.verify().await.unwrap());
    assert!(source.observe().await.is_err());
    assert!(source.verify().await.is_err());
    assert_eq!(source.query_count(), 6);
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
}
