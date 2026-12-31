use super::fixture::{
    LOAD, SESSIONS, bound, from_server, lookup_from, lookup_of, native_lookup, owner, reader, replies, waiter,
};
use super::*;
use crate::activity::reads::held::database_context::fixture::row as authority;
use crate::activity::reads::held::fixture::{awaiting_command, details, metadata, without_statement};
use crate::activity::reads::held::page_targets::fixture::participant;
use crate::activity::reads::roster::{self, fixture::position};
use crate::row::{NativeRow, Val, replace};
use crate::session::{ReadError, ReadResult};
use culprit_model::{DatabaseIdentity, error::SourceRefusal};
use culprit_protocol::SourceShutdown;
use culprit_protocol::request_work::RequestOrigin;

#[test]
fn a_login_without_the_definitions_misses_the_rows_that_name_an_index() {
    use crate::reads::{DeclaredRecipe, Hidden};
    let hidden = declared::BlockingChain::RECIPE.parts.iter().flat_map(|part| part.hides);
    let hides: Vec<_> =
        hidden.filter_map(|hidden| if let Hidden::Rows(hides) = hidden { Some(hides) } else { None }).collect();
    let misses = |column: &str| hides.iter().any(|hides| hides(&NativeRow::of(&[(column, Val::Null)])));
    assert!(misses("index_name") && !misses("object_name"));
}

#[tokio::test]
async fn the_server_must_have_room_before_the_lock_chain_is_read() {
    let lookup = native_lookup().await;
    let sample = crate::resources::reads::history::fixture::instance_pressure_row();
    let busy = replace(&sample, &[("runnable_tasks", Val::Int(1000))]);
    for (load, reason) in [(vec![busy], CollectionStop::Pressure), (vec![], CollectionStop::PressureUnavailable)] {
        let mut values = bound();
        values.push(Ok(load));
        let mut current = reader(values, CollectionBudget::default());
        let error = current.capture_focused_blocking_with_profile(&lookup, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), reason);
        assert_eq!(current.session().calls.len(), LOAD + 1);
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn the_exact_original_and_owner_use_one_frame_guarded_current_sql_and_final_participant() {
    let lookup = native_lookup().await;
    let mut current = reader(replies(vec![waiter(), owner()], true, true), CollectionBudget::default());
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(read.outcome.binding, FocusedRequestBinding::Matched);
    assert_eq!(read.request_end, BlockingRequestState::SameStatement);
    assert_eq!(read.outcome.membership, FocusedRequestMembership::Observed);
    assert_eq!(read.closure.status, BlockingClosureStatus::Observed);
    assert!(!read.frame.snapshot.coverage.complete_scope);
    assert_eq!(read.frame.snapshot.observations, 2);
    assert_eq!(current.query_count(), 11);
    let [crate::sql_parameter::SqlParameter::Text(selectors), ..] = current.session().calls[10].parameters.as_slice()
    else {
        panic!()
    };
    assert!(selectors.contains(&format!("handle=\"{}\"", "AB".repeat(64))));
    assert_eq!(selectors.matches("<text ").count(), 1, "idle-owner previous batches are uncollected");
    assert_eq!(current.session().calls[6].limit, 1);
    assert_eq!(current.session().calls[10].limit, 1);
    assert_eq!(read.frame.rows.len(), 2);
    let waiter_row = read.frame.rows.iter().find(|row| row.key.session.id == "42").unwrap();
    let owner_row = read.frame.rows.iter().find(|row| row.key.session.id == "55").unwrap();
    assert!(waiter_row.statement.is_available());
    assert!(!owner_row.statement.is_available());
    assert!(
        waiter_row
            .wait
            .as_ref()
            .unwrap()
            .owners
            .iter()
            .any(|owner| owner.session() == Some(owner_row.key.session.clone()))
    );
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
    assert_eq!(current.session().closed, 1);
}

/// The owner ran nothing when the sessions were listed. By the time of the details, it has begun a request. If that one
/// waits for somebody, the chain goes on, and this read doesn't have where.
#[tokio::test]
async fn a_chain_whose_owner_waits_by_now_did_not_come_to_its_end() {
    let lookup = native_lookup().await;
    let listed = [waiter(), owner()];
    for (waits_for, status) in [(77, BlockingClosureStatus::DepthLimit), (0, BlockingClosureStatus::Observed)] {
        let begun = ["request_id", "request_generation", "request_database_id", "state"];
        let begun = begun.map(|name| (name, waiter().get(name).unwrap().clone()));
        let by_now = replace(&replace(&owner(), &begun), &[("blocking_session_id", Val::Int(waits_for))]);
        let mut values = replies(vec![waiter(), by_now], true, true);
        values[5] = Ok(vec![participant(position(&listed, "42"), &waiter())]);
        values.insert(SESSIONS, Ok(vec![roster::fixture::of(&listed)]));
        let mut current = reader(values, CollectionBudget::default());
        let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert_eq!((read.closure.status, read.frame.rows.len()), (status, 2));
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn missing_reused_and_changed_statement_participants_never_acquire_replacement_sql_or_recover_the_incident() {
    let lookup = native_lookup().await;
    for changed in [
        None,
        Some(vec![("session_generation", Val::Text("2020-01-01T07:00:01".into()))]),
        Some(vec![("request_generation", Val::Text("2020-01-01T07:58:01".into()))]),
        Some(vec![("statement_start", Val::Int(2))]),
    ] {
        let values = changed.as_ref().map(|changes| vec![replace(&waiter(), changes)]).unwrap_or_default();
        let mut current = reader(replies(values, false, false), CollectionBudget::default());
        let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert_eq!(
            read.outcome.binding,
            if changed.is_none() {
                FocusedRequestBinding::ParticipantMissing
            } else {
                FocusedRequestBinding::ParticipantChanged
            }
        );
        assert_eq!(read.outcome.membership, FocusedRequestMembership::NotObserved);
        assert_eq!(read.request_end, BlockingRequestState::NotRead);
        assert_eq!(read.closure.status, BlockingClosureStatus::NotRead);
        assert!(read.frame.rows.is_empty());
        assert_eq!(current.query_count(), 9);
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn an_incomplete_census_cannot_become_original_absence_or_an_owner_context_claim() {
    let lookup = native_lookup().await;
    let everybody = [waiter(), owner()];
    let mut values = replies(everybody.to_vec(), false, false);
    values.insert(SESSIONS, Ok(vec![roster::fixture::cut_off(&roster::fixture::of(&everybody))]));
    let mut current = reader(values, CollectionBudget::default());
    let error = current.capture_focused_blocking_with_profile(&lookup, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
    assert_eq!(current.query_count(), 6);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
    let hidden = replace(&waiter(), &[("database_wide", Val::Int(0))]);
    let mut current = reader(replies(vec![hidden], false, false), CollectionBudget::default());
    assert!(current.capture_focused_blocking_with_profile(&lookup, None).await.is_err());
    assert_eq!(current.query_count(), 6);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

const REPLICA: &str = "91487244-730d-4b83-8e49-d482241c7288";

/// The primary of an availability group has a replica ID, and it is as writable as a server without one.
#[tokio::test]
async fn every_edition_whose_sessions_are_polled_names_the_blocker() {
    for server in [
        (3, 14, None),
        (2, 15, None),
        (3, 16, None),
        (2, 16, None),
        (4, 16, None),
        (2, 17, None),
        (3, 17, None),
        (8, 16, Some(REPLICA)),
        (3, 16, Some(REPLICA)),
    ] {
        let values = from_server(server, replies(vec![waiter(), owner()], true, true));
        let mut current = reader(values, CollectionBudget::default());
        let lookup = lookup_from(server, waiter()).await;
        let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert_eq!(read.outcome.binding, FocusedRequestBinding::Matched, "{server:?}");
        assert_eq!(read.closure.status, BlockingClosureStatus::Observed, "{server:?}");
        assert!(read.frame.rows.iter().any(|row| row.key.session.id == "55"), "{server:?}");
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

/// A person can ask on every release. Nobody asks by himself on one that is no longer maintained.
#[tokio::test]
async fn a_built_in_approval_refuses_a_release_that_is_no_longer_maintained_by_its_name() {
    use crate::{activity::profile::ActivityReadApproval, capture_recipes::releases, session::scripted::Pinned};
    let lookup = lookup_from((2, 13, None), waiter()).await;
    let approval = ActivityReadApproval::Builtin(std::sync::Arc::new(Pinned) as _);
    for (approval, refused) in [(None, None), (Some(&approval), Some("SQL Server 2016"))] {
        let values = from_server((2, 13, None), replies(vec![waiter(), owner()], true, true));
        let mut current = reader(values, CollectionBudget::default());
        let read = current.capture_focused_blocking_with_profile(&lookup, approval).await;
        let refusal = read.err().map(|error| error.diagnostic().and_then(|cause| cause.refusal.clone()));
        let releases = releases::approved();
        let releases: Vec<_> = releases.iter().map(String::as_str).collect();
        assert_eq!(refusal, refused.map(|name| Some(SourceRefusal::unapproved_release(name, &releases))));
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

/// A person can ask on SQL Server 2025 too. A collector doesn't, before anybody agrees to what it costs there.
#[tokio::test]
async fn a_built_in_approval_asks_only_where_the_question_costs_what_its_row_says() {
    use crate::{activity::profile::ActivityReadApproval, session::scripted::Pinned};
    let approval = ActivityReadApproval::Builtin(std::sync::Arc::new(Pinned) as _);
    let approved = ["SQL Server 2022", "Azure SQL Database", "Azure SQL Managed Instance"];
    let of_2025 = SourceRefusal::unapproved_release("SQL Server 2025", &approved);
    for (server, approval, refused) in [
        ((2, 16, None), Some(&approval), None),
        ((2, 17, None), None, None),
        ((2, 17, None), Some(&approval), Some(of_2025)),
    ] {
        let mut current =
            reader(from_server(server, replies(vec![waiter(), owner()], true, true)), CollectionBudget::default());
        let lookup = lookup_from(server, waiter()).await;
        let read = current.capture_focused_blocking_with_profile(&lookup, approval).await;
        let refusal = read.err().map(|error| error.diagnostic().and_then(|cause| cause.refusal.clone()));
        assert_eq!(refusal, refused.map(Some), "{server:?}");
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn unknown_original_role_and_foreign_scope_are_not_promoted() {
    let lookup = native_lookup().await;
    for (fault, change) in
        [("role", ("updateability", Val::Text("READ_ONLY".into()))), ("epoch", ("database_guid", Val::Null))]
    {
        let mut values = replies(vec![waiter()], false, false);
        values[2] = Ok(vec![replace(&authority(3), &[change, ("replica_id", Val::Null)])]);
        let mut current = reader(values, CollectionBudget::default());
        assert!(current.capture_focused_blocking_with_profile(&lookup, None).await.is_err(), "{fault}");
        assert!(current.query_count() <= 5, "{fault}");
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
    let mut wrong = lookup;
    let foreign_target: culprit_protocol::CollectionTarget =
        DatabaseIdentity::server(crate::ID, "shop", "foreign.invalid", 1433, None).into();
    let origin = wrong.origin.as_origin();
    wrong.origin = RequestOrigin { target: &foreign_target, ..origin }.into_owned();
    let mut current = reader(replies(vec![waiter()], false, false), CollectionBudget::default());
    assert!(current.capture_focused_blocking_with_profile(&wrong, None).await.is_err());
    assert!(current.query_count() <= 5);
}

#[tokio::test]
async fn changed_final_source_or_unconfirmed_work_is_not_repaired_by_equal_cached_context_or_close() {
    let lookup = native_lookup().await;
    let mut values = replies(vec![waiter(), owner()], true, true);
    values[8] = Ok(vec![replace(
        &authority(3),
        &[("replica_id", Val::Null), ("recovery_fork_guid", Val::Text("another-fork".into()))],
    )]);
    let mut current = reader(values, CollectionBudget::default());
    assert!(current.capture_focused_blocking_with_profile(&lookup, None).await.is_err());
    assert_eq!(current.query_count(), 10);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
    for position in 0..10 {
        let mut values = replies(vec![waiter(), owner()], true, true);
        values[position] = Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        let mut current = reader(values, CollectionBudget::default());
        current.fixture_session_mut().shutdown = SourceShutdown::Unconfirmed;
        let error = current.capture_focused_blocking_with_profile(&lookup, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        assert_eq!(current.query_count(), position as u32 + 1 + u32::from(position > SESSIONS));
        assert_eq!(current.close().await, SourceShutdown::Unconfirmed);
    }
}

#[tokio::test]
async fn a_final_participant_clock_must_follow_the_frame_and_precede_the_final_native_bound() {
    let lookup = native_lookup().await;
    for at in ["2020-01-01T05:59:59Z", "2020-01-01T06:00:01Z"] {
        let mut values = replies(vec![waiter(), owner()], true, true);
        values[5] = Ok(vec![replace(
            &participant(position(&[waiter(), owner()], "42"), &waiter()),
            &[("observed_at", Val::Text(at.into()))],
        )]);
        let mut current = reader(values, CollectionBudget::default());
        let error = current.capture_focused_blocking_with_profile(&lookup, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(current.query_count(), 10);
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn missing_owner_generation_does_not_join_a_visible_reused_session_number() {
    let lookup = native_lookup().await;
    let unknown = replace(&waiter(), &[("blocker_generation", Val::Null)]);
    let mut values = replies(vec![unknown, owner()], true, true);
    values[5] = Ok(vec![participant(0, &waiter())]); // The one that waits is the only one that is asked about.
    let mut current = reader(values, CollectionBudget::default());
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(read.frame.rows.len(), 1);
    assert_eq!(read.frame.rows[0].key.session.id, "42");
    assert_eq!(
        read.frame.rows[0].wait.as_ref().unwrap().owners,
        vec![ActivityWaitOwner::Session { id: "55".into(), generation: None }]
    );
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn the_final_request_guard_preserves_changed_missing_and_unknown_as_distinct_outcomes() {
    let lookup = native_lookup().await;
    for (change, expected) in [
        (("checked_request_generation", Val::Text("2020-01-01T07:58:02".into())), Some(BlockingRequestState::Changed)),
        (("checked_request_id", Val::Null), Some(BlockingRequestState::Missing)),
        (("checked_sql_handle", Val::Null), None),
    ] {
        let mut values = replies(vec![waiter(), owner()], true, true);
        values[5] = Ok(vec![replace(&participant(position(&[waiter(), owner()], "42"), &waiter()), &[change])]);
        let mut current = reader(values, CollectionBudget::default());
        let observed = current.capture_focused_blocking_with_profile(&lookup, None).await;
        if let Some(expected) = expected {
            assert_eq!(observed.unwrap().request_end, expected);
        } else {
            assert_eq!(CollectionStop::from_error(&observed.err().unwrap()), CollectionStop::SourceUnavailable);
        }
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_prelogin_sentinel_in_the_live_frame_withdraws_generation_authority_before_enrichment() {
    let lookup = native_lookup().await;
    let prelogin = replace(&waiter(), &[("session_generation", Val::Text("1900-01-01T00:00:00".into()))]);
    let mut current = reader(replies(vec![prelogin], false, false), CollectionBudget::default());
    let error = current.capture_focused_blocking_with_profile(&lookup, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
    assert_eq!(current.query_count(), 6);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

/// The session that holds the lock, while it runs a statement of its own.
fn working_owner() -> NativeRow {
    replace(
        &metadata(55),
        &[
            ("edition", Val::Int(3)),
            ("major", Val::Int(16)),
            ("replica_id", Val::Null),
            ("command", Val::Text("UPDATE".into())),
            ("state", Val::Text("running".into())),
            ("wait_type", Val::Null),
            ("wait_ms", Val::Null),
            ("blocking_session_id", Val::Int(0)),
            ("blocker_generation", Val::Null),
        ],
    )
}
fn awaiting_waiter() -> NativeRow {
    awaiting_command(&waiter())
}
fn with_next_command(row: &NativeRow) -> NativeRow {
    let text = |row: &NativeRow, name: &str| row.columns().find(|(key, _)| *key == name).unwrap().1.clone();
    replace(row, &["sql_handle", "statement_start", "statement_end"].map(|name| (name, text(&waiter(), name))))
}
fn awaiting_replies(checked: &NativeRow) -> Vec<ReadResult<Vec<NativeRow>>> {
    let mut values = bound();
    values.push(Ok(vec![crate::resources::reads::history::fixture::instance_pressure_row()]));
    let sessions = vec![awaiting_waiter(), working_owner()];
    let check = participant(position(&sessions, "42"), checked);
    values.extend([Ok(sessions), Ok(vec![check])]);
    values.extend(bound());
    values.push(Ok(vec![details(0, "UPDATE dbo.orders SET value=1 WHERE id=42")]));
    values
}

#[tokio::test]
async fn a_blocked_request_that_awaits_its_next_command_names_its_blocker_and_the_blockers_statement() {
    let lookup = lookup_of(awaiting_waiter()).await;
    assert!(lookup.origin.as_origin().statement_identity.is_none());
    let mut current = reader(awaiting_replies(&awaiting_waiter()), CollectionBudget::default());
    let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(read.outcome.binding, FocusedRequestBinding::Matched);
    assert_eq!(read.request_end, BlockingRequestState::SameStatement);
    assert_eq!(read.closure.status, BlockingClosureStatus::Observed);
    let row = |id: &str| read.frame.rows.iter().find(|row| row.key.session.id == id).unwrap();
    assert!(row("42").statement_identity.is_none());
    assert!(!row("42").statement.is_available());
    let blocker = Some(row("55").key.session.clone());
    assert!(row("42").wait.as_ref().unwrap().owners.iter().any(|owner| owner.session() == blocker));
    assert!(row("55").statement_identity.is_some());
    assert!(row("55").statement.is_available());
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn a_blocked_request_between_commands_is_the_same_only_while_nothing_about_it_changes() {
    let lookup = lookup_of(awaiting_waiter()).await;
    for current in [
        replace(&awaiting_waiter(), &[("session_generation", Val::Text("2020-01-01T07:00:01".into()))]),
        replace(&awaiting_waiter(), &[("request_generation", Val::Text("2020-01-01T07:58:01".into()))]),
        with_next_command(&awaiting_waiter()),
    ] {
        let mut native = reader(replies(vec![current], false, false), CollectionBudget::default());
        let read = native.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert_eq!(read.outcome.binding, FocusedRequestBinding::ParticipantChanged);
        assert!(read.frame.rows.is_empty());
        assert_eq!(native.close().await, SourceShutdown::Quiescent);
    }
    let mut native = reader(awaiting_replies(&with_next_command(&awaiting_waiter())), CollectionBudget::default());
    let read = native.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
    assert_eq!(read.request_end, BlockingRequestState::Changed, "the command started after the lock was read");
    assert_eq!(native.close().await, SourceShutdown::Quiescent);
}

/// The batch waits for a table that another session is altering, so SQL Server hasn't compiled it yet.
fn compiling() -> NativeRow {
    without_statement(&replace(&waiter(), &[("wait_type", Val::Text("LCK_M_SCH_S".into()))]))
}

#[tokio::test]
async fn another_text_or_a_later_request_of_the_session_is_not_the_one_that_waited_before_its_first_statement() {
    let lookup = lookup_of(compiling()).await;
    for changed in [
        ("sql_handle", Val::Text("CD".repeat(64))),
        ("request_generation", Val::Text("2020-01-01T07:58:01".into())),
        ("session_generation", Val::Text("2020-01-01T07:00:01".into())),
    ] {
        let now = replace(&compiling(), std::slice::from_ref(&changed));
        let mut current = reader(replies(vec![now], false, false), CollectionBudget::default());
        let read = current.capture_focused_blocking_with_profile(&lookup, None).await.unwrap();
        assert_eq!(read.outcome.binding, FocusedRequestBinding::ParticipantChanged, "{}", changed.0);
        assert!(read.frame.rows.is_empty());
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}
