use super::*;
use crate::activity::MssqlActivityPoint;
use crate::activity::locks::MssqlActivityLock;
use crate::activity::reads::held::IdentityDetail;
use crate::activity::reads::held::blocking::fixture::{native_lookup, reader, replies, waiter};
use crate::activity::reads::held::fixture::metadata;
use crate::activity::reads::sql::{self, RequestFields};
use crate::row::{NativeRow, Val, replace};
use culprit_protocol::{CollectionBudget, SourceShutdown};

fn native_owner() -> NativeRow {
    replace(
        &metadata(55),
        &[
            ("edition", Val::Int(3)),
            ("major", Val::Int(16)),
            ("replica_id", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
            ("wait_type", Val::Text("ASYNC_NETWORK_IO".into())),
            ("wait_ms", Val::Int(37)),
        ],
    )
}
fn raw(row: &NativeRow, name: &str) -> Val {
    row.columns().find(|(field, _)| *field == name).unwrap().1.clone()
}
fn native_waiter(count: Option<i64>) -> NativeRow {
    let owner = native_owner();
    let original = waiter();
    let mut columns = original.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    columns.extend([
        ("output_context_collected", Val::Int(1)),
        ("output_request_population_visible", Val::Int(1)),
        ("output_owner_current_requests", count.map_or(Val::Null, Val::Int)),
        ("output_owner_request_id", raw(&owner, "request_id")),
        ("output_owner_request_generation", raw(&owner, "request_generation")),
        ("output_owner_wait_type", raw(&owner, "wait_type")),
        ("output_owner_wait_ms", raw(&owner, "wait_ms")),
        ("output_owner_sql_handle", raw(&owner, "sql_handle")),
        ("output_owner_statement_start", raw(&owner, "statement_start")),
        ("output_owner_statement_end", raw(&owner, "statement_end")),
        ("output_owner_request_database_id", raw(&owner, "request_database_id")),
    ]);
    NativeRow::of(&columns)
}
fn blocking_session_point(rows: &[MssqlActivityPoint]) -> &MssqlBlockingSessionPoint {
    rows.iter()
        .find(|row| row.key.session.id == "42")
        .and_then(|row| row.wait.as_ref())
        .and_then(|wait| wait.resources.as_ref())
        .into_iter()
        .flatten()
        .find_map(|lock| match lock.native.as_deref() {
            Some(MssqlActivityLock::BlockingSession(point)) => Some(point.as_ref()),
            _ => None,
        })
        .unwrap()
}

#[tokio::test]
async fn one_batched_original_cohort_precedes_count_and_preserves_the_ordinary_metadata_projection() {
    let lookup = native_lookup().await;
    let (sql, cohort) = query(&lookup, IdentityDetail::Endpoint, RequestFields::COMMON).unwrap();
    assert_eq!(sql.matches("JOIN sys.dm_exec_requests orr").count(), 1);
    assert_eq!(sql.matches("@output_cohort.nodes('/cohort/session')").count(), 1);
    let (unpacking, metadata) = sql.split_once("oc(x);\n").unwrap();
    assert!(unpacking.contains("oc.x.value('@id[1]','int')") && unpacking.contains("oc.x.value('@login[1]'"));
    // With the XML list inside, SQL Server prices the statement so high that in a memory incident it never gets its memory.
    assert!(!metadata.contains(".nodes("), "{metadata}");
    let group = metadata.split("FROM @output_sessions oc").nth(1).unwrap().split(") output_roster").next().unwrap();
    assert!(group.contains("os.session_id=oc.session_id AND os.login_time=oc.login_time"));
    assert!(!group.contains("database_id=DB_ID()"));
    assert!(!group.contains("TOP"));
    assert!(!group.contains("OVER("));
    assert!(cohort.matches("<session ").count() <= MAX_COHORT_SESSIONS);
    assert!(cohort.contains(&format!("id=\"{}\"", lookup.origin.as_origin().actor.session.id)));
    for owner in &lookup.owner_sessions {
        assert!(cohort.contains(&format!("id=\"{}\"", owner.id)));
    }
    let ordinary = sql::metadata(IdentityDetail::Endpoint, RequestFields::COMMON);
    assert!(!ordinary.contains("output_cohort"));
    assert!(!ordinary.contains("output_owner_"));
}

/// Joined last, the blocker makes SQL Server sort whole rows a second time, and with 450 sessions that sort spills. A poll
/// of the whole instance asks for less memory the other way.
#[test]
fn a_request_finds_its_blocker_before_the_rows_get_wide() {
    let blocker = "LEFT MERGE JOIN sys.dm_exec_sessions b ON b.session_id=r.blocking_session_id)\n  ON r.session_id=";
    let blocking = super::statement(IdentityDetail::Endpoint, RequestFields::COMMON);
    assert_eq!(blocking.matches(blocker).count(), 1, "{blocking}");
    assert!(blocking.contains("LEFT MERGE JOIN (sys.dm_exec_requests r"));
    let ordinary = sql::metadata(IdentityDetail::Endpoint, RequestFields::COMMON);
    assert!(!ordinary.contains(blocker) && ordinary.contains("b ON b.session_id=r.blocking_session_id"));
}

#[tokio::test]
async fn the_same_focused_reader_retains_native_session_output_and_one_request_without_an_extra_dispatch() {
    let lookup = native_lookup().await;
    let mut reader =
        reader(replies(vec![native_waiter(Some(1)), native_owner()], true, true), CollectionBudget::default());
    let capture = reader.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(reader.query_count(), 9);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let point = blocking_session_point(&capture.frame.rows);
    let [owner] = point.owners.as_slice() else { panic!() };
    assert!(owner.complete_request_population);
    assert_eq!(owner.current_requests, Some(culprit_model::Counter::new(1)));
    assert_eq!(owner.native_wait.as_deref(), Some("ASYNC_NETWORK_IO"));
    assert_eq!(owner.wait_ms, Some(culprit_model::Counter::new(37)));
    assert!(owner.actor.is_some());
    assert!(owner.statement.is_some());
}

#[tokio::test]
async fn null_or_multiple_native_requests_keep_session_blocking_without_output_request_attribution() {
    for count in [None, Some(2)] {
        let lookup = native_lookup().await;
        let mut reader =
            reader(replies(vec![native_waiter(count), native_owner()], true, true), CollectionBudget::default());
        let capture = reader.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert_eq!(reader.query_count(), 9);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        let point = blocking_session_point(&capture.frame.rows);
        let [owner] = point.owners.as_slice() else { panic!() };
        assert_eq!(owner.current_requests, count.and_then(culprit_model::Counter::from_i64));
        assert!(owner.actor.is_none());
        assert!(owner.native_wait.is_none());
        assert!(owner.wait_ms.is_none());
        assert_eq!(capture.frame.rows.len(), 2);
    }
}

#[tokio::test]
async fn unsupported_or_null_complete_visibility_never_promotes_a_visible_single_output_row() {
    for visibility in [Val::Int(0), Val::Null] {
        let lookup = native_lookup().await;
        let row = replace(&native_waiter(Some(1)), &[("output_request_population_visible", visibility)]);
        let mut reader = reader(replies(vec![row, native_owner()], true, true), CollectionBudget::default());
        let captured = reader.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert_eq!(reader.query_count(), 9);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        let point = blocking_session_point(&captured.frame.rows);
        let [owner] = point.owners.as_slice() else { panic!() };
        assert!(!owner.complete_request_population);
        assert!(owner.actor.is_none());
        assert!(owner.native_wait.is_none());
    }
}

#[tokio::test]
async fn an_impossible_wait_time_of_a_blocker_costs_only_itself() {
    let lookup = native_lookup().await;
    let waiter = replace(&native_waiter(Some(1)), &[("output_owner_wait_ms", Val::Int(-1))]);
    let mut reader = reader(replies(vec![waiter, native_owner()], true, true), CollectionBudget::default());
    let capture = reader.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    let [owner] = blocking_session_point(&capture.frame.rows).owners.as_slice() else { panic!() };
    assert_eq!(owner.wait_ms, None);
    assert_eq!(owner.native_wait.as_deref(), Some("ASYNC_NETWORK_IO"));
    assert!(owner.actor.is_some() && owner.complete_request_population);
    assert_eq!(capture.frame.snapshot.coverage.unread_counts, [crate::row::lacks("output_owner_wait_ms", 1)]);
}
