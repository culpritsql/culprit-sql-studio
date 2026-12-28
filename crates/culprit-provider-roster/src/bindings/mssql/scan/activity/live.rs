//! Installed SQL Server Live binding and session-action qualification tests through `MssqlBinding`.
use super::super::super::MssqlBinding;
use crate::Provider;
use culprit_model::{Environment, SessionAction, error::ErrorCode};
use culprit_mssql::activity::reads::held::fixture::{details, idle};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::{self, activity_metadata, replace};

fn live_platform() -> NativeRow {
    culprit_mssql_provider::native_test_support::scripted::azure_metadata()
}

fn live_authority() -> NativeRow {
    let base = activity_metadata(0);
    let mut columns: Vec<_> = base.columns().map(|(name, value)| (name, value.clone())).collect();
    let database = base.str("database_name").unwrap();
    columns.extend([
        ("selected_database_id", Val::Int(7)),
        ("catalog_database_id", Val::Int(7)),
        ("catalog_database_name", Val::Text(database)),
        ("database_created_without_offset", Val::Text("2019-01-01T00:00:00".into())),
        ("database_file_guid", Val::Text("11111111-2222-3333-4444-555555555555".into())),
        ("database_file_create_lsn", Val::Null),
        ("database_guid", Val::Null),
        ("recovery_fork_guid", Val::Null),
        ("local_process_id", Val::Int(11)),
        ("local_started_ticks", Val::Int(100)),
        ("local_now_ticks", Val::Int(1_000)),
        ("local_started_without_offset", Val::Text("2020-01-01T04:00:00".into())),
        ("local_epoch_visible", Val::Bool(true)),
    ]);
    NativeRow::of(&columns)
}

#[tokio::test]
async fn production_live_binding_keeps_census_and_omits_action_authority() {
    let replies = vec![Ok(vec![activity_metadata(42)]), Ok(vec![details(0, "SELECT original_statement")])];
    let (driver, trace) =
        scripted::provider_in_environment("fixture.invalid", 1433, Environment::Production, Some(1), replies).unwrap();
    let (live, database) = MssqlBinding::bind(driver).live_with_database().await.unwrap();
    assert_eq!(live.activity_census.as_ref().unwrap().source.target.database(), database.as_ref());
    assert!(live.sessions[0].action_target.is_none());
    assert!(live.session_actions.is_empty());
    assert!(live.session_action_route.is_none());
    assert_eq!(live.sessions[0].sql.as_deref(), Some("SELECT original_statement"));
    assert_eq!(trace.calls().len(), 3);
    assert_eq!(trace.close_count(), 1);
}

/// The whole view used to fail then, also on production.
#[tokio::test]
async fn a_live_view_keeps_its_sessions_if_their_sql_does_not_come() {
    let late = || Err(scripted::ScriptError::Stopped(culprit_protocol::CollectionStop::TimedOut));
    let refused = || Err(scripted::refusal(ErrorCode::PermissionDenied, 300));
    for (reply, says) in [
        (late(), "Culprit's question about the SQL of these statements ran out of time."),
        (refused(), "The server doesn't let Culprit's login see the SQL of these statements."),
    ] {
        let replies = vec![Ok(vec![activity_metadata(42)]), reply];
        let (driver, trace) =
            scripted::provider_in_environment("fixture.invalid", 1433, Environment::Production, Some(1), replies)
                .unwrap();
        let (live, _) = MssqlBinding::bind(driver).live_with_database().await.unwrap();
        assert_eq!((live.sessions.len(), live.sessions[0].reads), (1, Some(20.0)));
        assert!(live.sessions[0].sql.is_none());
        assert_eq!(live.notes.iter().map(|note| note.as_str()).collect::<Vec<_>>(), [says]);
        assert_eq!((trace.calls().len(), trace.close_count()), (3, 1));
    }
}

#[tokio::test]
async fn nonproduction_live_binding_retains_verified_action_target_and_terminate_action() {
    let authority = live_authority();
    let replies = vec![
        Ok(vec![live_platform()]),
        Ok(vec![authority.clone()]),
        Ok(vec![activity_metadata(42)]),
        Ok(vec![authority]),
        Ok(vec![details(0, "SELECT original_statement")]),
    ];
    let (driver, trace) =
        scripted::provider_in_environment("fixture.invalid", 1433, Environment::Development, Some(1), replies).unwrap();
    let (live, database) = MssqlBinding::bind(driver).live_with_database().await.unwrap();
    let action = live.sessions[0].action_target.as_ref().unwrap();
    assert_eq!(action.activity.session.id, "42");
    assert_eq!(action.activity.session.generation, "2020-01-01T07:00:00.1533333");
    let request = action.activity.request.as_ref().unwrap();
    assert_eq!(request.id, "0");
    assert_eq!(request.generation, "2020-01-01T07:58:00.3066667");
    assert!(action.activity.transaction.is_none());
    assert!(action.context.has_qualified_local_owner());
    assert_eq!(action.context.target.database(), database.as_ref());
    assert!(action.statement.is_some(), "retain the original native handle and offsets");
    assert_eq!(live.session_actions, vec![SessionAction::Terminate]);
    assert_eq!(trace.calls().len(), 6);
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn missing_member_or_denied_authority_keeps_live_sessions_without_action_targets() {
    for denied in [false, true] {
        let unknown = replace(&live_authority(), &[("replica_id", Val::Null)]);
        let mut replies = if denied {
            vec![Err(scripted::refusal(ErrorCode::PermissionDenied, 300))]
        } else {
            vec![Ok(vec![live_platform()]), Ok(vec![unknown.clone()])]
        };
        let frame = replace(
            &activity_metadata(42),
            &[(
                "replica_id",
                if denied { Val::Text("91487244-730d-4b83-8e49-d482241c7288".into()) } else { Val::Null },
            )],
        );
        replies.push(Ok(vec![frame]));
        if !denied {
            replies.push(Ok(vec![unknown]));
        }
        replies.push(Ok(vec![details(0, "SELECT original_statement")]));
        let (driver, trace) =
            scripted::provider_in_environment("fixture.invalid", 1433, Environment::Development, Some(1), replies)
                .unwrap();
        let (live, _) = MssqlBinding::bind(driver).live_with_database().await.unwrap();
        assert_eq!(live.sessions.len(), 1);
        assert_eq!(live.sessions[0].sql.as_deref(), Some("SELECT original_statement"));
        assert!(live.sessions[0].action_target.is_none());
        assert!(live.session_actions.is_empty());
        assert!(!live.notes.is_empty());
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn a_blocker_in_another_database_is_shown_without_an_action_target() {
    let authority = live_authority();
    let elsewhere = [
        ("session_database", Val::Text("other_database".into())),
        ("scope_basis", Val::Int(4)),
        ("transaction_id", Val::Null),
    ];
    let foreign = replace(&idle(55), &elsewhere);
    let replies = vec![
        Ok(vec![live_platform()]),
        Ok(vec![authority.clone()]),
        Ok(vec![activity_metadata(42), foreign]),
        Ok(vec![authority]),
        Ok(vec![details(0, "SELECT foreign_context"), details(1, "SELECT original_statement")]),
    ];
    let (driver, trace) =
        scripted::provider_in_environment("fixture.invalid", 1433, Environment::Development, Some(1), replies).unwrap();
    let (live, _) = MssqlBinding::bind(driver).live_with_database().await.unwrap();
    let session = |id: &str| live.sessions.iter().find(|session| session.id == id).unwrap();
    assert_eq!(session("55").database.as_deref(), Some("other_database"));
    assert!(session("55").action_target.is_none() && session("42").action_target.is_some());
    assert_eq!(trace.calls().len(), 6);
    assert_eq!(trace.close_count(), 1);
}
