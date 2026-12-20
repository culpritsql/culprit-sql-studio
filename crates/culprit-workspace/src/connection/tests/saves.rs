use crate::{ConnectionSaveWarning, NewConnection, Workspace};
use std::fs;

fn draft(host: &str) -> NewConnection {
    NewConnection { name: "shop".into(), input: format!("postgres://reader@{host}/shop").into(), ..Default::default() }
}

fn workspace() -> (tempfile::TempDir, Workspace) {
    let home = tempfile::tempdir().unwrap();
    let workspace = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    (home, workspace)
}

#[test]
fn preferences_follow_a_saved_connection_across_rename_and_restart_but_never_a_reused_alias() {
    let (home, ws) = workspace();
    let original = ws.connections().add(draft("first")).unwrap();
    let scope = original.preference_scope;
    assert_eq!(scope.len(), 64);
    assert_ne!(scope, ws.connections().id("shop").unwrap());
    assert_eq!(ws.connections().rename("shop", "orders").unwrap().preference_scope, scope);
    drop(ws);
    let ws = Workspace::open_in(home.path(), std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
    let connections = ws.connections();
    assert_eq!(connections.get("orders").unwrap().preference_scope, scope);
    ws.store.update("orders", |stored| stored.host = "second".into()).unwrap();
    assert_ne!(connections.get("orders").unwrap().preference_scope, scope);
    connections.remove("orders").unwrap().report_retirement.unwrap();
    let recreated = connections.add(draft("first")).unwrap();
    assert_ne!(recreated.preference_scope, scope);
    let (replaced, _) = connections.replace(draft("first")).unwrap();
    assert_ne!(replaced.preference_scope, recreated.preference_scope);
}

#[test]
fn a_replacement_between_selection_and_commit_is_not_edited_renamed_or_removed() {
    let (_home, workspace) = workspace();
    let connections = workspace.connections();
    let old = connections.add(draft("first")).unwrap();
    let selected = || connections.displayed(&old.name, &old.preference_scope).unwrap();
    let (edit, rename, remove) = (selected(), selected(), selected());
    let (new, _) = connections.replace(draft("first")).unwrap();
    let replacement = workspace.store.get(&new.name).unwrap();

    assert!(connections.displayed(&old.name, &old.preference_scope).is_err());
    assert!(edit.apply_edits([crate::ConnectionEdit::AgentAccess(crate::AgentAccess::Off)]).is_err());
    assert!(rename.rename("new-name").is_err());
    assert!(remove.remove().is_err());
    assert_eq!(workspace.store.get(&new.name).unwrap(), replacement);
    assert!(connections.get("new-name").is_err());
    let removed = connections.displayed(&new.name, &new.preference_scope).unwrap().remove().unwrap();
    removed.report_retirement.unwrap();
    assert!(connections.list().unwrap().is_empty());
}

#[test]
fn reverting_the_saved_values_does_not_restore_an_earlier_edit_selection() {
    let (_home, workspace) = workspace();
    let connections = workspace.connections();
    let original = connections.add(draft("first")).unwrap();
    let stale = connections.displayed(&original.name, &original.preference_scope).unwrap();
    connections.set_environment(&original.name, culprit_model::Environment::Production).unwrap();
    connections.set_environment(&original.name, original.environment).unwrap();
    let restored = workspace.store.get(&original.name).unwrap();

    assert!(stale.apply_edits([crate::ConnectionEdit::AgentAccess(crate::AgentAccess::Off)]).is_err());
    assert_eq!(workspace.store.get(&original.name).unwrap(), restored);
}

#[test]
fn explicit_query_log_is_part_of_the_connection_commit() {
    let (home, ws) = workspace();
    let connections = ws.connections();
    let path = home.path().join("queries.log");
    assert!(connections.add_with_query_log(draft("first"), Some(&path)).is_err());
    assert!(connections.list().unwrap().is_empty());

    connections.add(draft("first")).unwrap();
    let original = ws.store.get("shop").unwrap();
    fs::write(&path, "unrecognized").unwrap();
    assert!(connections.replace_with_query_log(draft("second"), Some(&path)).is_err());
    assert_eq!(ws.store.get("shop").unwrap(), original);

    fs::write(&path, "{\"sql\":\"SELECT 1\",\"ms\":1}\n").unwrap();
    let (saved, warning) = connections.replace_with_query_log(draft("second"), Some(&path)).unwrap();
    assert!(warning.is_none());
    assert_eq!(saved.host, "second");
    assert_eq!(saved.query_log, Some(path.canonicalize().unwrap().to_string_lossy().into_owned()));
    assert_eq!(ws.store.get("shop").unwrap().query_log, saved.query_log);
}

#[test]
fn committed_add_replace_and_rename_report_cleanup_failures_as_warnings() {
    let (_home, ws) = workspace();
    let connections = ws.connections();
    fs::create_dir_all(ws.paths.reports_dir("shop")).unwrap();
    fs::write(ws.paths.removed_reports_dir(), "obstruct retirement").unwrap();
    let saved = connections.add(draft("first")).unwrap();
    assert_eq!(saved.save_warning, Some(ConnectionSaveWarning::StandaloneReportsNotMoved));

    let old_id = connections.id("shop").unwrap();
    fs::create_dir_all(ws.paths.reports_dir(&old_id)).unwrap();
    let (saved, _) = connections.replace(draft("second")).unwrap();
    assert_eq!(saved.save_warning, Some(ConnectionSaveWarning::ReplacedReportsNotMoved));
    assert_ne!(connections.id("shop").unwrap(), old_id);
    assert_eq!(connections.get("shop").unwrap().host, "second");

    fs::create_dir_all(ws.paths.reports_dir("next")).unwrap();
    let renamed = connections.rename("shop", "next").unwrap();
    assert_eq!(renamed.save_warning, Some(ConnectionSaveWarning::StandaloneReportsNotMoved));
    assert!(connections.get("shop").is_err());
    assert_eq!(connections.get("next").unwrap().host, "second");
}

#[test]
fn an_unconfirmed_directory_sync_preserves_both_the_visible_result_and_previous_reports() {
    use crate::store::FAIL_NEXT_DECLARATION_SYNC;
    let (_home, ws) = workspace();
    let connections = ws.connections();
    FAIL_NEXT_DECLARATION_SYNC.set(true);
    let first = connections.add(draft("first")).unwrap();
    assert_eq!(first.save_warning, Some(ConnectionSaveWarning::DurabilityUnconfirmed));
    assert_eq!(connections.get("shop").unwrap().host, "first");
    let reports = ws.paths.reports_dir(&connections.id("shop").unwrap());
    fs::create_dir_all(&reports).unwrap();
    fs::write(reports.join("old"), "previous").unwrap();

    FAIL_NEXT_DECLARATION_SYNC.set(true);
    let (saved, _) = connections.replace(draft("second")).unwrap();
    assert_eq!(saved.save_warning, Some(ConnectionSaveWarning::DurabilityUnconfirmed));
    assert_eq!(connections.get("shop").unwrap().host, "second");
    assert_eq!(fs::read_to_string(reports.join("old")).unwrap(), "previous");

    FAIL_NEXT_DECLARATION_SYNC.set(true);
    let renamed = connections.rename("shop", "next").unwrap();
    assert_eq!(renamed.save_warning, Some(ConnectionSaveWarning::DurabilityUnconfirmed));
    assert_eq!(connections.get("next").unwrap().host, "second");
    assert!(connections.get("shop").is_err());
    assert!(connections.rename("next", "shop").unwrap().save_warning.is_none());
}

#[test]
fn invalid_edits_do_not_publish_any_changes_or_rotate_the_route() {
    use crate::{AgentAccess, ConnectionEdit};
    use culprit_model::Environment;

    let (home, ws) = workspace();
    let connections = ws.connections();
    connections.add(draft("first")).unwrap();
    let original = ws.store.get("shop").unwrap();
    let missing = home.path().join("missing.log");
    let edits = [
        ConnectionEdit::Environment(Environment::Production),
        ConnectionEdit::AgentAccess(AgentAccess::Off),
        ConnectionEdit::QueryLog(Some(&missing)),
    ];
    assert!(connections.apply_edits("shop", edits).is_err());
    assert_eq!(ws.store.get("shop").unwrap(), original);
}

#[test]
fn committed_edits_return_the_visible_row_when_directory_sync_fails() {
    use crate::{AgentAccess, ConnectionSettings, SshConfig, store::FAIL_NEXT_DECLARATION_SYNC};
    use culprit_model::Environment;

    let (_home, ws) = workspace();
    let connections = ws.connections();
    connections.add(draft("first")).unwrap();
    let check = |saved: crate::ConnectionInfo| {
        assert_eq!(saved.save_warning, Some(ConnectionSaveWarning::DurabilityUnconfirmed));
        let current = connections.get("shop").unwrap();
        assert_eq!(saved.preference_scope, current.preference_scope);
        assert_eq!(saved.environment, current.environment);
        assert_eq!(saved.agent_access, current.agent_access);
        assert_eq!(saved.ssh, current.ssh);
        assert_eq!(saved.query_log, current.query_log);
    };
    FAIL_NEXT_DECLARATION_SYNC.set(true);
    check(connections.set_environment("shop", Environment::Production).unwrap());
    FAIL_NEXT_DECLARATION_SYNC.set(true);
    let settings = ConnectionSettings { environment: Environment::Local, security: None };
    check(connections.set_settings("shop", &settings).unwrap());
    FAIL_NEXT_DECLARATION_SYNC.set(true);
    check(ws.set_agent_access("shop", AgentAccess::Off).unwrap());
    FAIL_NEXT_DECLARATION_SYNC.set(true);
    let ssh = SshConfig { destination: "jump.example.test".into(), port: Some(2222), identity_file: None };
    check(connections.set_ssh("shop", Some(ssh)).unwrap());
    FAIL_NEXT_DECLARATION_SYNC.set(true);
    check(connections.set_query_log("shop", None).unwrap());
    let row = ws.store.get("shop").unwrap();
    assert!(row.no_query_log);
    assert!(row.ssh.is_some());
    assert_eq!(row.environment, Environment::Local);
    assert_eq!(row.agent, Some(AgentAccess::Off));
}

#[test]
fn a_concurrent_edit_prevents_renaming_a_different_row() {
    let (_home, ws) = workspace();
    let connections = ws.connections();
    connections.add(draft("first")).unwrap();
    let initial = ws.store.get("shop").unwrap();
    connections.replace(draft("second")).unwrap();
    assert!(ws.store.rename_if_current("shop", "next", Some(&initial)).is_err());
    assert_eq!(connections.get("shop").unwrap().host, "second");
    assert!(connections.get("next").is_err());
}
