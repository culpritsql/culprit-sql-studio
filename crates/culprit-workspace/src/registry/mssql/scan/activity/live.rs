use culprit_core::{SessionAction, facts::mssql::bind_live};
use culprit_mssql_provider::native_test_support::activity_inspection;

#[tokio::test]
async fn production_live_binding_keeps_census_and_omits_action_authority() {
    let (reading, database) = activity_inspection::live_production_reading().await;
    let live = bind_live(reading).unwrap();
    assert_eq!(live.activity_census.as_ref().unwrap().source.target.database(), Some(&database));
    assert!(live.sessions[0].action_target.is_none());
    assert!(live.session_actions.is_empty());
    assert!(live.session_action_route.is_none());
    assert_eq!(live.sessions[0].sql.as_deref(), Some("SELECT original_statement"));
}

#[tokio::test]
async fn nonproduction_live_binding_retains_verified_action_target_and_terminate_action() {
    let (reading, _) = activity_inspection::live_nonproduction_reading().await;
    let live = bind_live(reading).unwrap();
    let expected = activity_inspection::live_expected_target().await;
    let action = live.sessions[0].action_target.as_ref().unwrap();
    assert_eq!(action.activity, expected.activity);
    assert!(action.context.has_qualified_local_owner());
    assert_eq!(action.context, expected.context);
    assert!(action.statement.is_some(), "retain the original native handle and offsets");
    assert_eq!(live.session_actions, vec![SessionAction::Terminate]);
}

#[tokio::test]
async fn missing_member_or_denied_authority_keeps_live_sessions_without_action_targets() {
    for denied in [false, true] {
        let (reading, _) = activity_inspection::live_missing_or_denied_authority_reading(denied).await;
        let live = bind_live(reading).unwrap();
        assert_eq!(live.sessions.len(), 1);
        assert_eq!(live.sessions[0].sql.as_deref(), Some("SELECT original_statement"));
        assert!(live.sessions[0].action_target.is_none());
        assert!(live.session_actions.is_empty());
        assert!(!live.notes.is_empty());
    }
}

#[tokio::test]
async fn foreign_database_sessions_remain_visible_without_action_targets() {
    let (reading, _) = activity_inspection::live_foreign_database_reading().await;
    let live = bind_live(reading).unwrap();
    assert_eq!(live.sessions[0].database.as_deref(), Some("other_database"));
    assert!(live.sessions[0].action_target.is_none());
    assert!(live.session_actions.is_empty());
}
