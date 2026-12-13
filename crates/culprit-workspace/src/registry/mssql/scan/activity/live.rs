//! Installed SQL Server Live binding and session-action qualification tests through `MssqlBinding`.
use super::super::super::MssqlBinding;
use culprit_core::Provider;
use culprit_model::{Environment, SessionAction, error::ErrorCode};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::{
    self, ScriptError, activity_metadata, instance_metadata, replace,
};

fn live_platform() -> NativeRow {
    replace(&instance_metadata(), &[("edition", Val::Int(5)), ("machine_name", Val::Null), ("process_id", Val::Null)])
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

fn details_row(id: i64, sql: &str) -> NativeRow {
    NativeRow::of(&[
        ("session_id", Val::Int(id)),
        ("session_generation", Val::Text("2020-01-01T07:00:00.1533333".into())),
        ("request_id", Val::Int(0)),
        ("request_generation", Val::Text("2020-01-01T07:58:00.3066667".into())),
        ("matched", Val::Int(1)),
        ("encrypted", Val::Bool(false)),
        ("source_bytes", Val::Int((sql.encode_utf16().count() * 2) as i64)),
        ("payload", Val::Text(sql.into())),
    ])
}

#[tokio::test]
async fn production_live_binding_keeps_census_and_omits_action_authority() {
    let replies = vec![Ok(vec![activity_metadata(42)]), Ok(vec![details_row(42, "SELECT original_statement")])];
    let (driver, trace) =
        scripted::provider_in_environment("fixture.invalid", 1433, Environment::Production, Some(1), replies).unwrap();
    let (live, database) = MssqlBinding(driver).live_with_database().await.unwrap();
    assert_eq!(live.activity_census.as_ref().unwrap().source.target.database(), database.as_ref());
    assert!(live.sessions[0].action_target.is_none());
    assert!(live.session_actions.is_empty());
    assert!(live.session_action_route.is_none());
    assert_eq!(live.sessions[0].sql.as_deref(), Some("SELECT original_statement"));
    assert_eq!(trace.calls().len(), 2);
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn nonproduction_live_binding_retains_verified_action_target_and_terminate_action() {
    let authority = live_authority();
    let replies = vec![
        Ok(vec![live_platform()]),
        Ok(vec![authority.clone()]),
        Ok(vec![activity_metadata(42)]),
        Ok(vec![details_row(42, "SELECT original_statement")]),
        Ok(vec![authority]),
    ];
    let (driver, trace) =
        scripted::provider_in_environment("fixture.invalid", 1433, Environment::Development, Some(1), replies).unwrap();
    let (live, database) = MssqlBinding(driver).live_with_database().await.unwrap();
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
    assert_eq!(trace.calls().len(), 5);
    assert_eq!(trace.close_count(), 1);
}

#[tokio::test]
async fn missing_member_or_denied_authority_keeps_live_sessions_without_action_targets() {
    for denied in [false, true] {
        let unknown = replace(&live_authority(), &[("replica_id", Val::Null)]);
        let mut replies = if denied {
            vec![Err(ScriptError::Source(culprit_model::error::Error::new(ErrorCode::PermissionDenied, "fixture")))]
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
        replies.extend([Ok(vec![frame]), Ok(vec![details_row(42, "SELECT original_statement")])]);
        if !denied {
            replies.push(Ok(vec![unknown]));
        }
        let (driver, trace) =
            scripted::provider_in_environment("fixture.invalid", 1433, Environment::Development, Some(1), replies)
                .unwrap();
        let (live, _) = MssqlBinding(driver).live_with_database().await.unwrap();
        assert_eq!(live.sessions.len(), 1);
        assert_eq!(live.sessions[0].sql.as_deref(), Some("SELECT original_statement"));
        assert!(live.sessions[0].action_target.is_none());
        assert!(live.session_actions.is_empty());
        assert!(!live.notes.is_empty());
        assert_eq!(trace.close_count(), 1);
    }
}

#[tokio::test]
async fn foreign_database_sessions_remain_visible_without_action_targets() {
    let authority = live_authority();
    let foreign = replace(
        &activity_metadata(42),
        &[("session_database", Val::Text("other_database".into())), ("scope_basis", Val::Int(5))],
    );
    let replies = vec![
        Ok(vec![live_platform()]),
        Ok(vec![authority.clone()]),
        Ok(vec![foreign]),
        Ok(vec![details_row(42, "SELECT foreign_context")]),
        Ok(vec![authority]),
    ];
    let (driver, trace) =
        scripted::provider_in_environment("fixture.invalid", 1433, Environment::Development, Some(1), replies).unwrap();
    let (live, _) = MssqlBinding(driver).live_with_database().await.unwrap();
    assert_eq!(live.sessions[0].database.as_deref(), Some("other_database"));
    assert!(live.sessions[0].action_target.is_none());
    assert!(live.session_actions.is_empty());
    assert_eq!(trace.calls().len(), 5);
    assert_eq!(trace.close_count(), 1);
}
