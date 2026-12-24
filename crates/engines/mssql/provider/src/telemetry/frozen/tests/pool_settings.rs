use super::*;
use crate::read::{ReadError, ReadResult, ReadSession};
use crate::resources::test_support::refusal;
use crate::resources::test_support::{FakeRead, replace};
use crate::telemetry::state::tests::clock;
use crate::value::{Rec, Val};
use culprit_model::{ErrorCode, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceState};
use culprit_mssql_knowledge::query_store::reads::history::fixture::opening;
use culprit_mssql_knowledge::query_store::reads::history::state_fixture::pressure;
use culprit_mssql_knowledge::resources::reads::history::pool::fixture::{
    settings_layout, settings_member, settings_point,
};
use culprit_mssql_knowledge::{ID, resources::pool::settings::bounded_budget};
use culprit_protocol::{CollectionStop, CollectionTarget, SourceShutdown};

const MEMBER: &str = "2020-01-01T06:00:00Z";
const FROM: &str = "2020-01-01T06:00:01Z";
const POINT: &str = "2020-01-01T06:00:02Z";
const UNTIL: &str = "2020-01-01T06:00:03Z";
const FINAL: &str = "2020-01-01T06:00:04Z";

fn target() -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: ID,
        kind: SharedResourceKind::Pool,
        namespace: NativeIdentity::new("fixture-server").qualified("kind", "azure-sql-logical-server"),
        native: NativeIdentity::new("fixture-pool"),
    }
}
pub(super) fn pool_subject() -> CollectionSubject {
    CollectionSubject::Shared { resource: target() }
}
pub(super) fn replies() -> Vec<ReadResult<Vec<Rec>>> {
    vec![
        Ok(vec![Rec::of(&[("edition", Val::Int(5))])]),
        Ok(vec![settings_member(MEMBER)]),
        Ok(vec![clock(false, FROM)]),
        Ok(vec![replace(
            &pressure(false),
            &[("observed_at", Val::Text(FROM.into())), ("sample_at", Val::Text(MEMBER.into()))],
        )]),
        Ok(settings_layout()),
        Ok(vec![settings_point(POINT)]),
        Ok(vec![clock(false, UNTIL)]),
        Ok(vec![settings_member(FINAL)]),
    ]
}

type PoolSettingsCapture = FrozenCapture<PoolSettingsRequest>;

fn capture_from_reader(reader: FakeRead, subject: &CollectionSubject, total: u32) -> Result<PoolSettingsCapture> {
    let budget = bounded_budget(&CollectionBudget { max_queries: total, ..Default::default() });
    let remaining = ReadSession::budget_after_setup(budget.clone())?;
    let io = reader.with_query_limit(remaining.max_queries);
    on_session(io, PoolSettingsRequest, opening(subject.clone(), budget))
}

fn capture_from_replies(
    rows: Vec<ReadResult<Vec<Rec>>>,
    subject: &CollectionSubject,
    total: u32,
) -> PoolSettingsCapture {
    capture_from_reader(FakeRead::new(rows), subject, total).unwrap()
}

#[tokio::test]
async fn pool_settings_reuse_state_owner_with_nine_total_dispatches_and_six_values() {
    let mut capture = capture_from_replies(replies(), &pool_subject(), 9);
    assert_eq!(capture.query_count(), 0);
    let frame = capture.observe().await.unwrap();
    assert_eq!(frame.target, CollectionTarget::Shared(target()));
    assert_eq!(frame.membership.member_observed_at, "2020-01-01T06:00:00.000000000Z");
    assert_eq!(frame.membership.point.as_ref().unwrap().observed_at, "2020-01-01T06:00:02.000000000Z");
    assert_eq!(frame.membership.point.as_ref().unwrap().database_id, 7);
    assert_eq!(frame.values.len(), 6);
    assert!(capture.verify().await.unwrap());
    assert_eq!(capture.query_count(), 8, "one independently counted SET makes total9");
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn denied_hidden_or_unknown_layout_keeps_original_membership_and_explicit_unavailable_not_healthy_empty() {
    for denied in [false, true] {
        let mut rows = replies();
        rows[4] = if denied { Err(refusal(ErrorCode::PermissionDenied, 300)) } else { Ok(vec![]) };
        let _ = rows.remove(5);
        let mut capture = capture_from_replies(rows, &pool_subject(), 9);
        let frame = capture.observe().await.unwrap();
        assert!(frame.membership.point.is_none());
        assert_eq!(frame.values.len(), 0);
        assert_eq!(frame.coverage.state, SourceState::Unavailable);
        assert_eq!(
            frame.coverage.error_code,
            Some(if denied { ErrorCode::PermissionDenied } else { ErrorCode::Unsupported })
        );
        assert!(!frame.coverage.complete_scope);
        assert!(capture.verify().await.unwrap());
        assert_eq!(capture.query_count(), 7);
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn caller_total_eight_cannot_borrow_the_setup_slot_or_skip_final_native_membership() {
    for total in [8, 9] {
        let mut capture = capture_from_replies(replies(), &pool_subject(), total);
        capture.observe().await.unwrap();
        if total == 8 {
            assert_eq!(CollectionStop::from_error(&capture.verify().await.err().unwrap()), CollectionStop::QueryLimit);
            assert_eq!(capture.query_count(), 7);
        } else {
            assert!(capture.verify().await.unwrap());
            assert_eq!(capture.query_count(), 8);
        }
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn final_member_server_pool_guids_role_and_backward_clock_cannot_complete_the_original_point() {
    for (name, value) in [
        ("server_name", Val::Text("foreign-server".into())),
        ("pool_name", Val::Text("foreign-pool".into())),
        ("incarnation", Val::Text("33333333-3333-3333-3333-333333333333".into())),
        ("physical_incarnation", Val::Text("44444444-4444-4444-4444-444444444444".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("observed_at", Val::Text(POINT.into())),
    ] {
        let mut rows = replies();
        rows[7] = Ok(vec![replace(&settings_member(FINAL), &[(name, value)])]);
        let mut capture = capture_from_replies(rows, &pool_subject(), 9);
        capture.observe().await.unwrap();
        assert!(!matches!(capture.verify().await, Ok(true)), "{name}");
        assert_eq!(capture.query_count(), 8);
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
    for at in [UNTIL, FINAL] {
        let mut rows = replies();
        rows[7] = Ok(vec![settings_member(at)]);
        let mut capture = capture_from_replies(rows, &pool_subject(), 9);
        capture.observe().await.unwrap();
        assert!(capture.verify().await.unwrap());
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn current_row_clock_outside_original_capture_or_changed_selected_database_stops_before_publication() {
    for change in ["clock", "database"] {
        let mut rows = replies();
        rows[5] = Ok(vec![if change == "clock" {
            settings_point("2020-01-01T05:59:59Z")
        } else {
            replace(&settings_point(POINT), &[("selected_database_id", Val::Int(8))])
        }]);
        let mut capture = capture_from_replies(rows, &pool_subject(), 9);
        assert!(capture.observe().await.is_err());
        assert!(capture.query_count() <= 7);
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn unrelated_subjects_unpooled_members_and_foreign_platforms_never_receive_the_pool_family() {
    let mut wrong = target();
    wrong.kind = SharedResourceKind::Instance;
    assert!(capture_from_reader(FakeRead::new(vec![]), &CollectionSubject::Shared { resource: wrong }, 9).is_err());
    for unpooled in [false, true] {
        let mut rows = replies();
        if unpooled {
            rows[1] = Ok(vec![replace(&settings_member(MEMBER), &[("pool_name", Val::Null)])]);
        } else {
            rows[0] = Ok(vec![Rec::of(&[("edition", Val::Int(3))])]);
        }
        let mut capture = capture_from_replies(rows, &pool_subject(), 9);
        assert!(capture.observe().await.is_err());
        assert_eq!(capture.query_count(), if unpooled { 2 } else { 1 });
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn native_cancellation_debt_stops_the_family_and_preserves_unconfirmed_close() {
    let mut rows = replies();
    rows[5] = Err(ReadError::Stopped(CollectionStop::CancellationUnconfirmed));
    let mut io = FakeRead::new(rows);
    io.shutdown = SourceShutdown::Unconfirmed;
    let mut capture = capture_from_reader(io, &pool_subject(), 9).unwrap();
    assert_eq!(
        CollectionStop::from_error(&capture.observe().await.err().unwrap()),
        CollectionStop::CancellationUnconfirmed
    );
    assert_eq!(capture.query_count(), 6);
    assert!(capture.verify().await.is_err());
    assert_eq!(capture.query_count(), 6);
    assert_eq!(capture.close().await, SourceShutdown::Unconfirmed);
}

fn database_replies(pooled: bool) -> Vec<ReadResult<Vec<Rec>>> {
    let mut rows = replies();
    if !pooled {
        for index in [1, 5, 7] {
            let values = rows[index].as_mut().unwrap();
            values[0] = replace(&values[0], &[("pool_name", Val::Null)]);
        }
    }
    rows
}

#[tokio::test]
async fn single_and_pooled_database_originals_use_the_same_six_field_reader_and_total_nine_budget() {
    for pooled in [false, true] {
        let mut capture = capture_from_replies(database_replies(pooled), &CollectionSubject::Database, 9);
        let frame = capture.observe().await.unwrap();
        let CollectionTarget::Database(database) = &frame.target else { panic!() };
        assert_eq!(database.database, "fixture-db");
        assert_eq!(database.incarnation.as_deref(), Some("11111111-1111-1111-1111-111111111111"));
        assert_eq!(&frame.membership.database, database);
        assert_eq!(frame.membership.elastic_pool.is_some(), pooled);
        assert_eq!(frame.values.len(), 6);
        assert!(capture.verify().await.unwrap());
        assert_eq!(capture.query_count(), 8, "SET consumes the ninth caller slot");
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
    let mut capture = capture_from_replies(database_replies(false), &CollectionSubject::Database, 8);
    capture.observe().await.unwrap();
    assert_eq!(CollectionStop::from_error(&capture.verify().await.err().unwrap()), CollectionStop::QueryLimit);
    assert_eq!(capture.close().await, SourceShutdown::Quiescent);
}

#[tokio::test]
async fn unpooled_database_final_name_guid_role_membership_and_clock_changes_refuse_the_original() {
    for (name, value) in [
        ("database_name", Val::Text("foreign-db".into())),
        ("incarnation", Val::Text("33333333-3333-3333-3333-333333333333".into())),
        ("physical_incarnation", Val::Text("44444444-4444-4444-4444-444444444444".into())),
        ("pool_name", Val::Text("new-membership".into())),
        ("elastic_pool_visibility", Val::Int(2)),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("observed_at", Val::Text(POINT.into())),
    ] {
        let mut rows = database_replies(false);
        let final_row = rows[7].as_mut().unwrap();
        final_row[0] = replace(&final_row[0], &[(name, value)]);
        let mut capture = capture_from_replies(rows, &CollectionSubject::Database, 9);
        capture.observe().await.unwrap();
        assert!(!matches!(capture.verify().await, Ok(true)), "{name}");
        assert_eq!(capture.query_count(), 8);
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn unavailable_single_database_settings_keep_original_context_without_inventing_an_elastic_pool() {
    for denied in [false, true] {
        let mut rows = database_replies(false);
        rows[4] = if denied { Err(refusal(ErrorCode::PermissionDenied, 300)) } else { Ok(vec![]) };
        let _ = rows.remove(5);
        let mut capture = capture_from_replies(rows, &CollectionSubject::Database, 9);
        let frame = capture.observe().await.unwrap();
        assert!(frame.membership.elastic_pool.is_none() && frame.membership.point.is_none());
        assert_eq!(frame.coverage.state, SourceState::Unavailable);
        assert!(frame.values.is_empty());
        assert!(capture.verify().await.unwrap());
        assert_eq!(capture.query_count(), 7);
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn optional_elastic_metadata_failure_does_not_hide_database_settings_or_authenticate_a_shared_pool() {
    for (visibility, expected) in [(1, ErrorCode::Unsupported), (2, ErrorCode::PermissionDenied)] {
        let mut rows = database_replies(false);
        for index in [1, 5, 7] {
            let values = rows[index].as_mut().unwrap();
            values[0] = replace(&values[0], &[("elastic_pool_visibility", Val::Int(visibility))]);
        }
        let shared_rows = rows.iter().map(|row| Ok(row.as_ref().unwrap().clone())).collect();
        let mut capture = capture_from_replies(rows, &CollectionSubject::Database, 9);
        let frame = capture.observe().await.unwrap();
        assert!(frame.membership.elastic_pool.is_none());
        assert_eq!(frame.membership.elastic_pool_error, Some(expected));
        assert_eq!(frame.values.len(), 6);
        assert_eq!(frame.coverage.state, SourceState::Collected);
        assert!(capture.verify().await.unwrap());
        assert_eq!(capture.query_count(), 8);
        assert_eq!(capture.close().await, SourceShutdown::Quiescent);
        let mut shared = capture_from_replies(shared_rows, &pool_subject(), 9);
        assert!(shared.observe().await.is_err());
        assert_eq!(shared.query_count(), 2);
        assert_eq!(shared.close().await, SourceShutdown::Quiescent);
    }
}
