use super::*;
use crate::resources::test_support::refusal;
use crate::{
    activity::{ActivityReader, IdentityDetail, ReadOptions},
    read::ReadError,
    resources::test_support::{FakeRead, replace},
    value::Val,
};
use culprit_model::{Environment, ErrorCode};
use culprit_mssql_knowledge::ID;
use culprit_protocol::{
    CollectionBudget, CollectionStop, SourceShutdown,
    activity::{AnswerPart, MissingPart, MissingReason},
    connection::ConnectionSpec,
};
pub(super) mod support;
use support::{authority, platform, target};

fn activity_reader(replies: Vec<crate::read::ReadResult<Vec<crate::value::Rec>>>) -> ActivityReader<FakeRead> {
    ActivityReader::new(
        FakeRead::new(replies),
        ReadOptions { budget: CollectionBudget::default(), identity: IdentityDetail::Endpoint },
        "fixture.invalid".into(),
        1433,
    )
}

#[tokio::test]
async fn production_live_reads_keep_the_original_query_count_and_do_not_acquire_action_authority() {
    let mut reader = activity_reader(vec![
        Ok(vec![culprit_mssql_knowledge::activity::reads::held::fixture::metadata(42)]),
        Ok(vec![culprit_mssql_knowledge::activity::reads::held::fixture::details(0, "SELECT original_statement")]),
    ]);
    let (live, database) = collect_native_from(&mut reader, false).await.unwrap();
    assert_eq!(live.census.context.target.database(), Some(&database));
    assert_eq!(reader.query_count(), 2);
    assert!(live.action_context.is_none());
    assert_eq!(live.census.rows[0].sql.as_deref(), Ok("SELECT original_statement"));
}

#[tokio::test]
async fn nonproduction_targets_keep_the_original_native_key_and_verified_member_not_an_endpoint_epoch() {
    let mut reader = activity_reader(vec![
        Ok(vec![platform()]),
        Ok(vec![authority()]),
        Ok(vec![culprit_mssql_knowledge::activity::reads::held::fixture::metadata(42)]),
        Ok(vec![authority()]),
        Ok(vec![culprit_mssql_knowledge::activity::reads::held::fixture::details(0, "SELECT original_statement")]),
    ]);
    let (live, database) = collect_native_from(&mut reader, true).await.unwrap();
    let context = live.action_context.as_ref().unwrap();
    assert!(context.has_qualified_local_owner());
    assert_eq!(live.census.context.target.database(), Some(&database));
    assert_eq!(context.target.database(), Some(&database));
    assert_eq!(context, &target().context);
    assert_eq!(live.census.rows[0].point.key, target().activity);
    assert!(live.census.rows[0].point.statement_identity.is_some(), "retain the original native handle and offsets");
    assert_eq!(reader.query_count(), 5);
}

#[tokio::test]
async fn missing_member_or_denied_authority_keeps_live_positives_without_an_action_target() {
    for denied in [false, true] {
        let unknown = replace(&authority(), &[("replica_id", Val::Null)]);
        let mut replies = if denied {
            vec![Err(refusal(ErrorCode::PermissionDenied, 300))]
        } else {
            vec![Ok(vec![platform()]), Ok(vec![unknown.clone()])]
        };
        let frame = replace(
            &culprit_mssql_knowledge::activity::reads::held::fixture::metadata(42),
            &[(
                "replica_id",
                if denied { Val::Text("91487244-730d-4b83-8e49-d482241c7288".into()) } else { Val::Null },
            )],
        );
        replies.push(Ok(vec![frame]));
        if !denied {
            replies.push(Ok(vec![unknown]));
        }
        replies.push(Ok(vec![culprit_mssql_knowledge::activity::reads::held::fixture::details(
            0,
            "SELECT original_statement",
        )]));
        let mut reader = activity_reader(replies);
        let (live, _) = collect_native_from(&mut reader, true).await.unwrap();
        assert_eq!(live.census.rows.len(), 1);
        assert_eq!(live.census.rows[0].sql.as_deref(), Ok("SELECT original_statement"));
        assert!(live.action_context.is_none());
        assert!(!live.notes.is_empty());
    }
}

#[tokio::test]
async fn foreign_database_sessions_remain_visible_without_borrowing_the_selected_database_target() {
    let foreign = replace(
        &culprit_mssql_knowledge::activity::reads::held::fixture::metadata(42),
        &[("session_database", Val::Text("other_database".into())), ("scope_basis", Val::Int(5))],
    );
    let mut reader = activity_reader(vec![
        Ok(vec![platform()]),
        Ok(vec![authority()]),
        Ok(vec![foreign]),
        Ok(vec![authority()]),
        Ok(vec![culprit_mssql_knowledge::activity::reads::held::fixture::details(0, "SELECT foreign_context")]),
    ]);
    let (live, _) = collect_native_from(&mut reader, true).await.unwrap();
    assert_eq!(live.census.rows[0].point.database.as_deref(), Some("other_database"));
    assert!(live.action_context.is_some());
}

#[tokio::test]
async fn malformed_native_authority_is_not_hidden_as_an_unavailable_action() {
    let mut reader = activity_reader(vec![
        Ok(vec![platform()]),
        Ok(vec![replace(&authority(), &[("database_name", Val::Text(String::new()))])]),
    ]);
    let error = collect_native_from(&mut reader, true).await.err().unwrap();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    assert_eq!(reader.query_count(), 2);
}

fn sessions_of_a_checked_server() -> Vec<crate::read::ReadResult<Vec<crate::value::Rec>>> {
    let sessions = culprit_mssql_knowledge::activity::reads::held::fixture::metadata(42);
    vec![Ok(vec![platform()]), Ok(vec![authority()]), Ok(vec![sessions])]
}

/// The server was checked before the SQL was asked for, so its sessions can still be ended.
#[tokio::test]
async fn a_late_or_refused_question_about_the_sql_costs_only_the_sql() {
    let late = || Err(ReadError::Stopped(CollectionStop::TimedOut));
    let denied = MissingReason::Refused { code: ErrorCode::PermissionDenied };
    for (reply, reason) in
        [(late(), MissingReason::NotInTime), (Err(refusal(ErrorCode::PermissionDenied, 300)), denied)]
    {
        let mut replies = sessions_of_a_checked_server();
        replies.extend([Ok(vec![authority()]), reply]);
        let mut reader = activity_reader(replies);
        let (live, _) = collect_native_from(&mut reader, true).await.unwrap();
        assert_eq!((live.census.rows.len(), reader.query_count()), (1, 5));
        assert!(live.census.rows[0].sql.is_err());
        assert_eq!(live.missing, [MissingPart { part: AnswerPart::Statements, reason }]);
        assert!(live.action_context.is_some() && live.notes.is_empty());
    }
}

/// Another session doesn't have to be the same server, so nobody asks it for the SQL of these ones.
#[tokio::test]
async fn sessions_of_a_server_that_is_too_slow_for_its_second_check_stay_but_nobody_can_end_them() {
    let mut replies = sessions_of_a_checked_server();
    replies.push(Err(ReadError::Stopped(CollectionStop::TimedOut)));
    let mut reader = activity_reader(replies);
    let (live, _) = collect_native_from(&mut reader, true).await.unwrap();
    assert_eq!((live.census.rows.len(), reader.query_count()), (1, 4));
    assert!(live.action_context.is_none());
    assert_eq!(live.notes.len(), 1);
    assert_eq!(live.missing, [MissingPart { part: AnswerPart::Statements, reason: MissingReason::NotInTime }]);
}

/// These sessions may be those of another server, or the statement may still run.
#[tokio::test]
async fn a_changed_server_or_an_unconfirmed_stop_still_ends_the_view() {
    for stop in [CollectionStop::SourceChanged, CollectionStop::CancellationUnconfirmed, CollectionStop::Cancelled] {
        let mut replies = sessions_of_a_checked_server();
        replies.push(Err(ReadError::Stopped(stop)));
        let error = collect_native_from(&mut activity_reader(replies), true).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
    }
}

#[tokio::test]
async fn direct_provider_actions_still_refuse_production_before_any_native_work() {
    let spec = ConnectionSpec {
        engine: Some(ID),
        host: "fixture.invalid".into(),
        user: Some("fixture".into()),
        password: Some("fixture".into()),
        environment: Environment::Production,
        ..Default::default()
    };
    let provider = crate::MssqlProvider::new(&spec).unwrap();
    let error = provider.interrupt_session(&target(), SessionAction::Terminate).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::PermissionDenied);
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
}
