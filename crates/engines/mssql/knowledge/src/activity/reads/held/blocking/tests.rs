use super::fixture::{native_lookup, owner, reader, replies, waiter};
use super::*;
use crate::activity::reads::held::database_context::fixture::row as authority;
use crate::instance::fixture::metadata as platform;
use crate::row::{Val, replace};
use crate::session::ReadError;
use culprit_model::DatabaseIdentity;
use culprit_protocol::SourceShutdown;
use culprit_protocol::request_work::RequestOrigin;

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
    assert_eq!(current.query_count(), 9, "nine reader dispatches plus the real session SET make the declared ten");
    let [crate::sql_parameter::SqlParameter::Text(selectors), ..] = current.session().calls[4].parameters.as_slice()
    else {
        panic!()
    };
    assert!(selectors.contains("session=\"42\""));
    assert!(!selectors.contains("session=\"55\""), "idle-owner previous batches are uncollected");
    assert_eq!(current.session().calls[4].limit, 1);
    assert_eq!(current.session().calls[5].limit, 1);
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
        assert_eq!(current.query_count(), 7);
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn an_incomplete_census_cannot_become_original_absence_or_an_owner_context_claim() {
    let lookup = native_lookup().await;
    let mut current = reader(
        replies(vec![waiter(), owner()], false, false),
        CollectionBudget { max_snapshot_rows: 1, ..Default::default() },
    );
    let error = current.capture_focused_blocking_with_profile(&lookup, None).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::RowLimit);
    assert_eq!(current.query_count(), 4);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
    let hidden = replace(&waiter(), &[("database_wide", Val::Int(0))]);
    let mut current = reader(replies(vec![hidden], false, false), CollectionBudget::default());
    assert!(current.capture_focused_blocking_with_profile(&lookup, None).await.is_err());
    assert_eq!(current.query_count(), 4);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unknown_original_role_foreign_scope_and_unverified_native_profiles_are_not_promoted() {
    let lookup = native_lookup().await;
    for fault in ["major", "edition", "role", "replica", "epoch"] {
        let mut values = replies(vec![waiter()], false, false);
        let change = match fault {
            "major" => vec![("major", Val::Int(17))],
            "edition" => vec![("edition", Val::Int(2))],
            "role" => vec![("updateability", Val::Text("READ_ONLY".into()))],
            "replica" => vec![("replica_id", Val::Text("91487244-730d-4b83-8e49-d482241c7288".into()))],
            _ => vec![("database_guid", Val::Null)],
        };
        let point = replace(&authority(3), &change);
        values[2] = Ok(vec![replace(
            &point,
            &[(
                "replica_id",
                if fault == "replica" { Val::Text("91487244-730d-4b83-8e49-d482241c7288".into()) } else { Val::Null },
            )],
        )]);
        if fault == "major" {
            values[0] = Ok(vec![replace(&platform(), &[("major", Val::Text("17".into()))])]);
        }
        if fault == "edition" {
            values[0] = Ok(vec![replace(&platform(), &[("edition", Val::Int(2))])]);
        }
        let mut current = reader(values, CollectionBudget::default());
        assert!(current.capture_focused_blocking_with_profile(&lookup, None).await.is_err(), "{fault}");
        assert!(current.query_count() <= 4, "{fault}");
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
    let mut wrong = lookup;
    let foreign_target: culprit_protocol::CollectionTarget =
        DatabaseIdentity::server(crate::ID, "shop", "foreign.invalid", 1433, None).into();
    let origin = wrong.origin.as_origin();
    wrong.origin = RequestOrigin { target: &foreign_target, ..origin }.into_owned();
    let mut current = reader(replies(vec![waiter()], false, false), CollectionBudget::default());
    assert!(current.capture_focused_blocking_with_profile(&wrong, None).await.is_err());
    assert!(current.query_count() <= 4);
}

#[tokio::test]
async fn changed_final_source_or_unconfirmed_work_is_not_repaired_by_equal_cached_context_or_close() {
    let lookup = native_lookup().await;
    let mut values = replies(vec![waiter(), owner()], true, true);
    let last = values.last_mut().unwrap();
    *last = Ok(vec![replace(
        &authority(3),
        &[("replica_id", Val::Null), ("recovery_fork_guid", Val::Text("another-fork".into()))],
    )]);
    let mut current = reader(values, CollectionBudget::default());
    assert!(current.capture_focused_blocking_with_profile(&lookup, None).await.is_err());
    assert_eq!(current.query_count(), 9);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
    for position in 0..9 {
        let mut values = replies(vec![waiter(), owner()], true, true);
        values[position] = Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
        let mut current = reader(values, CollectionBudget::default());
        current.fixture_session_mut().shutdown = SourceShutdown::Unconfirmed;
        let error = current.capture_focused_blocking_with_profile(&lookup, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        assert_eq!(current.query_count(), position as u32 + 1);
        assert_eq!(current.close().await, SourceShutdown::Unconfirmed);
    }
}

#[tokio::test]
async fn a_final_participant_clock_must_follow_the_frame_and_precede_the_final_native_bound() {
    let lookup = native_lookup().await;
    for at in ["2020-01-01T05:59:59Z", "2020-01-01T06:00:01Z"] {
        let mut values = replies(vec![waiter(), owner()], true, true);
        values[5] = Ok(vec![replace(
            &crate::activity::reads::held::page_targets::fixture::participant(0, &waiter()),
            &[("observed_at", Val::Text(at.into()))],
        )]);
        let mut current = reader(values, CollectionBudget::default());
        let error = current.capture_focused_blocking_with_profile(&lookup, None).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        assert_eq!(current.query_count(), 9);
        assert_eq!(current.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn missing_owner_generation_does_not_join_a_visible_reused_session_number() {
    let lookup = native_lookup().await;
    let unknown = replace(&waiter(), &[("blocker_generation", Val::Null)]);
    let mut current = reader(replies(vec![unknown, owner()], true, true), CollectionBudget::default());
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
        values[5] = Ok(vec![replace(
            &crate::activity::reads::held::page_targets::fixture::participant(0, &waiter()),
            &[change],
        )]);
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
    assert_eq!(current.query_count(), 4);
    assert_eq!(current.close().await, SourceShutdown::Quiescent);
}
