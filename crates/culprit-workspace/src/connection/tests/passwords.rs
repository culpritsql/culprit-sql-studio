use super::super::*;
use crate::{Workspace, secrets};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

type SetHook = Box<dyn FnOnce() + Send>;

/// A keychain fixture that can refuse deletion or interleave a route edit with a password write.
#[derive(Default)]
struct Refusing {
    secrets: secrets::Memory,
    refuse: AtomicBool,
    after_set: std::sync::Mutex<Option<SetHook>>,
}

impl SecretStore for Refusing {
    fn get(&self, account: &str) -> Result<Option<Secret>> {
        self.secrets.get(account)
    }
    fn set(&self, account: &str, secret: &Secret) -> Result<()> {
        self.secrets.set(account, secret)?;
        let action = self.after_set.lock().unwrap().take();
        if let Some(action) = action {
            action();
        }
        Ok(())
    }
    fn delete(&self, account: &str) -> Result<()> {
        if self.refuse.load(Ordering::SeqCst) {
            return Err(Error::new(ErrorCode::Internal, "OS keychain: denied for example-password"));
        }
        self.secrets.delete(account)
    }
}

fn connection(name: &str, with_password: bool) -> NewConnection {
    let input = if with_password {
        "postgres://app:example-password@db.example/shop"
    } else {
        "postgres://app@db.example/shop"
    };
    NewConnection { name: name.into(), input: input.into(), ..Default::default() }
}

#[test]
fn refused_password_deletion_warns_without_blocking_removal_or_reusing_the_secret() {
    let home = tempfile::tempdir().unwrap();
    let keychain = Arc::new(Refusing::default());
    let ws = Workspace::with_paths(
        Paths { config: home.path().into(), data: home.path().into() },
        keychain.clone(),
        std::sync::Arc::new(culprit_core::builtin_roster()),
    );
    ws.add_connection(connection("shop", true)).unwrap();
    let old_id = ws.connection_id("shop").unwrap();
    let old_account = ws.store.get("shop").unwrap().password_account.unwrap();
    let reports = ws.paths.reports_dir(&old_id);
    std::fs::create_dir_all(&reports).unwrap();
    std::fs::write(reports.join("latest.json"), "saved report").unwrap();

    keychain.refuse.store(true, Ordering::SeqCst);
    ws.rename_connection("shop", "shop-renamed").unwrap();
    let removal = ws.remove_connection("shop-renamed").unwrap();
    removal.report_retirement.unwrap();
    let warning = removal.warning.unwrap();
    assert!(warning.contains(&old_account));
    assert!(warning.contains(crate::secrets::KEYCHAIN_SERVICE));
    assert!(!warning.contains("example-password"));
    assert_eq!(ws.connection("shop-renamed").unwrap_err().code, ErrorCode::NotFound);
    assert!(
        keychain.get(&old_account).unwrap().as_ref().map(Secret::expose_secret) == Some("example-password"),
        "credential did not match the fixture"
    );
    assert!(!reports.exists());
    let retired = std::fs::read_dir(ws.paths.removed_reports_dir()).unwrap().next().unwrap().unwrap().path();
    assert_eq!(std::fs::read_to_string(retired.join("latest.json")).unwrap(), "saved report");

    let added = ws.add_connection(connection("shop-renamed", false)).unwrap();
    assert!(!added.has_secret);
    assert_ne!(ws.connection_id("shop-renamed").unwrap(), old_id);
    let removal = ws.remove_connection("shop-renamed").unwrap();
    removal.report_retirement.unwrap();
    assert_eq!(removal.warning, None);
}

#[test]
fn replacement_warns_about_the_previous_accounts_password() {
    let home = tempfile::tempdir().unwrap();
    let keychain = Arc::new(Refusing::default());
    let ws = Workspace::with_paths(
        Paths { config: home.path().into(), data: home.path().into() },
        keychain.clone(),
        std::sync::Arc::new(culprit_core::builtin_roster()),
    );
    ws.add_connection(connection("shop", true)).unwrap();
    let old_id = ws.connection_id("shop").unwrap();
    let old_account = ws.store.get("shop").unwrap().password_account.unwrap();

    keychain.refuse.store(true, Ordering::SeqCst);
    let (connection, warning) = ws.replace_connection(connection("shop", false)).unwrap();
    let warning = warning.unwrap();
    assert!(warning.contains(&old_account));
    assert!(!warning.contains("example-password"));
    assert!(!connection.has_secret);
    assert_ne!(ws.connection_id("shop").unwrap(), old_id);
}

#[test]
fn explicit_saved_password_is_cleaned_up_for_non_password_auth() {
    for replacing in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let keychain = Arc::new(Refusing::default());
        let ws = Workspace::with_paths(
            Paths { config: home.path().into(), data: home.path().into() },
            keychain.clone(),
            std::sync::Arc::new(culprit_core::builtin_roster()),
        );
        ws.add_connection(NewConnection {
            name: "shop".into(),
            input: "mssql://reader:example-password@db.invalid/shop".into(),
            auth: Some(AuthKind::Entra),
            ..Default::default()
        })
        .unwrap();
        let saved = ws.store.get("shop").unwrap();
        assert_eq!(saved.auth, AuthKind::Entra);
        let account = saved.password_account.unwrap();
        assert!(keychain.get(&account).unwrap().is_some());
        keychain.refuse.store(true, Ordering::SeqCst);

        let warning = if replacing {
            ws.replace_connection(connection("shop", false)).unwrap().1
        } else {
            ws.remove_connection("shop").unwrap().warning
        };
        let warning = warning.expect("cleanup must attempt to delete the saved password");
        assert!(warning.contains(&account));
        assert!(!warning.contains("example-password"));
    }
}

#[test]
fn committed_removal_keeps_its_cleanup_warning_when_report_retirement_fails() {
    let home = tempfile::tempdir().unwrap();
    let keychain = Arc::new(Refusing::default());
    let ws = Workspace::with_paths(
        Paths { config: home.path().into(), data: home.path().into() },
        keychain.clone(),
        std::sync::Arc::new(culprit_core::builtin_roster()),
    );
    ws.add_connection(connection("shop", true)).unwrap();
    let id = ws.connection_id("shop").unwrap();
    let account = ws.store.get("shop").unwrap().password_account.unwrap();
    let reports = ws.paths.reports_dir(&id);
    std::fs::create_dir_all(&reports).unwrap();
    std::fs::write(ws.paths.removed_reports_dir(), "obstruct retirement").unwrap();
    keychain.refuse.store(true, Ordering::SeqCst);

    let result = ws.remove_connection("shop");
    assert_eq!(ws.connection("shop").unwrap_err().code, ErrorCode::NotFound);
    assert!(reports.exists());
    let removal = result.expect("metadata already committed");
    let retirement = removal.report_retirement.unwrap_err();
    assert_eq!(retirement.code, ErrorCode::Internal);
    assert!(retirement.hint.is_none());
    let warning = removal.warning.expect("cleanup warning must arrive as a value");
    assert!(warning.contains(&account));
    assert!(!warning.contains("example-password"));
}

fn password_fixture() -> (tempfile::TempDir, crate::Workspace, std::sync::Arc<Refusing>) {
    let home = tempfile::tempdir().unwrap();
    let secrets = std::sync::Arc::new(Refusing::default());
    let roster = std::sync::Arc::new(Roster::new([Engine::Postgres]).unwrap());
    let workspace = crate::Workspace::open_in(home.path(), roster).with_secrets(secrets.clone());
    workspace
        .add_connection_in(NewConnection {
            name: "orders".into(),
            input: "postgres://reader@old.example.test/orders".into(),
            password: Some("fixture-old-password".into()),
            ..Default::default()
        })
        .unwrap();
    (home, workspace, secrets)
}

#[test]
fn password_edit_does_not_change_the_replacement_row_or_leave_an_old_secret() {
    let (_home, workspace, secrets) = password_fixture();
    let original = workspace.store.get("orders").unwrap();
    let replacement = StoredConnection {
        id: store::new_connection_id(),
        engine: Engine::Mysql,
        host: "replacement.example.test".into(),
        options: Default::default(),
        password_account: None,
        password_env: Some("FIXTURE_REPLACEMENT_PASSWORD".into()),
        ..original.clone()
    };
    let replacement_id = replacement.id.clone();
    secrets.secrets.set(&replacement_id, &"fixture-replacement-password".into()).unwrap();
    let store = store::Store::new(workspace.paths());
    *secrets.after_set.lock().unwrap() = Some(Box::new(move || {
        store.insert_or_replace("orders", replacement, true).unwrap();
    }));

    let error = workspace.set_password_in("orders", &"fixture-new-password".into()).unwrap_err();
    let expected = culprit_core::SessionActionTarget::changed();
    assert_eq!((error.code, error.message), (expected.code, expected.message));
    let saved = workspace.store.get("orders").unwrap();
    assert_eq!(saved.id, replacement_id);
    assert_eq!(saved.engine, Engine::Mysql);
    assert!(saved.password_account.is_none());
    assert_eq!(saved.password_env.as_deref(), Some("FIXTURE_REPLACEMENT_PASSWORD"));
    assert_eq!(secrets.get(&replacement_id).unwrap().unwrap().expose_secret(), "fixture-replacement-password");
    assert!(secrets.get(original.password_account.as_deref().unwrap()).unwrap().is_none());
}

#[test]
fn password_edit_preserves_the_prior_secret_when_the_same_routes_revision_changes() {
    let (_home, workspace, secrets) = password_fixture();
    let original = workspace.store.get("orders").unwrap();
    let store = store::Store::new(workspace.paths());
    *secrets.after_set.lock().unwrap() = Some(Box::new(move || {
        store.update("orders", |row| row.environment = Environment::Production).unwrap();
    }));

    let error = workspace.set_password_in("orders", &"fixture-new-password".into()).unwrap_err();
    assert_eq!(error.message, culprit_core::SessionActionTarget::changed().message);
    let saved = workspace.store.get("orders").unwrap();
    assert_eq!(saved.id, original.id);
    assert_eq!(saved.environment, Environment::Production);
    assert_eq!(saved.password_account, original.password_account);
    assert_eq!(saved.password_env, original.password_env);
    assert_eq!(
        secrets.get(original.password_account.as_deref().unwrap()).unwrap().unwrap().expose_secret(),
        "fixture-old-password"
    );
}

mod crash_tests;
