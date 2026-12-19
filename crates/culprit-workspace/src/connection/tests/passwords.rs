use super::super::*;
use crate::{Workspace, secrets};
use culprit_model::{
    AuthKind, EngineId, Environment, Secret,
    error::{Error, ErrorCode, Result},
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::provider_observation::ProviderReadKind;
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
    reads: std::sync::atomic::AtomicUsize,
    deletions: std::sync::atomic::AtomicUsize,
}

impl SecretStore for Refusing {
    fn get(&self, account: &str) -> Result<Option<Secret>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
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
        self.deletions.fetch_add(1, Ordering::SeqCst);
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
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    );
    ws.connections().add(connection("shop", true)).unwrap();
    let old_id = ws.connections().id("shop").unwrap();
    let old_account = ws.store.get("shop").unwrap().password_account.unwrap();
    let reports = ws.paths.reports_dir(&old_id);
    std::fs::create_dir_all(&reports).unwrap();
    std::fs::write(reports.join("latest.json"), "saved report").unwrap();

    keychain.refuse.store(true, Ordering::SeqCst);
    ws.connections().rename("shop", "shop-renamed").unwrap();
    let removal = ws.connections().remove("shop-renamed").unwrap();
    removal.report_retirement.unwrap();
    let warning = removal.warning.unwrap();
    assert!(warning.contains(&old_account));
    assert!(warning.contains(crate::secrets::KEYCHAIN_SERVICE));
    assert!(!warning.contains("example-password"));
    assert_eq!(ws.connections().get("shop-renamed").unwrap_err().code, ErrorCode::NotFound);
    assert!(
        keychain.get(&old_account).unwrap().as_ref().map(Secret::expose_secret) == Some("example-password"),
        "credential did not match the fixture"
    );
    assert!(!reports.exists());
    let retired = std::fs::read_dir(ws.paths.removed_reports_dir()).unwrap().next().unwrap().unwrap().path();
    assert_eq!(std::fs::read_to_string(retired.join("latest.json")).unwrap(), "saved report");

    let added = ws.connections().add(connection("shop-renamed", false)).unwrap();
    assert!(!added.has_secret);
    assert_ne!(ws.connections().id("shop-renamed").unwrap(), old_id);
    let removal = ws.connections().remove("shop-renamed").unwrap();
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
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    );
    ws.connections().add(connection("shop", true)).unwrap();
    let old_id = ws.connections().id("shop").unwrap();
    let old_account = ws.store.get("shop").unwrap().password_account.unwrap();

    keychain.refuse.store(true, Ordering::SeqCst);
    let (connection, warning) = ws.connections().replace(connection("shop", false)).unwrap();
    let warning = warning.unwrap();
    assert!(warning.contains(&old_account));
    assert!(!warning.contains("example-password"));
    assert!(!connection.has_secret);
    assert_ne!(ws.connections().id("shop").unwrap(), old_id);
}

#[test]
fn explicit_saved_password_is_cleaned_up_for_non_password_auth() {
    for replacing in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let keychain = Arc::new(Refusing::default());
        let ws = Workspace::with_paths(
            Paths { config: home.path().into(), data: home.path().into() },
            keychain.clone(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        );
        // Seed a legacy stored row with non-password auth and an existing staged password account.
        ws.connections()
            .add(NewConnection {
                name: "shop".into(),
                input: "mssql://reader:example-password@db.invalid/shop".into(),
                auth: Some(AuthKind::PASSWORD),
                ..Default::default()
            })
            .unwrap();
        ws.store.update("shop", |stored| stored.auth = AuthKind::ENTRA).unwrap();
        let saved = ws.store.get("shop").unwrap();
        assert_eq!(saved.auth, AuthKind::ENTRA);
        let account = saved.password_account.unwrap();
        assert!(keychain.get(&account).unwrap().is_some());
        keychain.refuse.store(true, Ordering::SeqCst);

        let warning = if replacing {
            ws.connections().replace(connection("shop", false)).unwrap().1
        } else {
            ws.connections().remove("shop").unwrap().warning
        };
        let warning = warning.expect("cleanup must attempt to delete the saved password");
        assert!(warning.contains(&account));
        assert!(!warning.contains("example-password"));
    }
}

#[test]
fn save_connection_rejects_password_and_password_env_for_non_password_auth() {
    let home = tempfile::tempdir().unwrap();
    let keychain = Arc::new(Refusing::default());
    let ws = Workspace::with_paths(
        Paths { config: home.path().into(), data: home.path().into() },
        keychain.clone(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    );
    let cases = [
        (
            "url-password-entra",
            NewConnection {
                name: "url-entra".into(),
                input: "postgres://canary_user:canary-secret-pw@canary-host.invalid:5432/shop".into(),
                auth: Some(AuthKind::ENTRA),
                ..Default::default()
            },
        ),
        (
            "url-password-none",
            NewConnection {
                name: "url-none".into(),
                input: "postgres://canary_user:canary-secret-pw@canary-host.invalid:5432/shop".into(),
                auth: Some(AuthKind::NONE),
                ..Default::default()
            },
        ),
        (
            "explicit-password-aws",
            NewConnection {
                name: "explicit-aws".into(),
                input: "postgres://canary_user@canary-host.invalid:5432/shop".into(),
                password: Some("canary-secret-pw".into()),
                auth: Some(AuthKind::AWS_IAM),
                ..Default::default()
            },
        ),
        (
            "password-env-entra",
            NewConnection {
                name: "env-entra".into(),
                input: "postgres://canary_user@canary-host.invalid:5432/shop".into(),
                password_env: Some("PATH".into()),
                auth: Some(AuthKind::ENTRA),
                ..Default::default()
            },
        ),
    ];
    for (label, draft) in cases {
        let name = draft.name.clone();
        let err = ws.connections().add(draft).err().unwrap_or_else(|| {
            panic!("{label}: add_connection must reject supplied password/password_env when auth != PASSWORD")
        });
        assert_eq!(err.code, ErrorCode::InvalidInput, "{label}");
        let encoded = serde_json::to_string(&err).unwrap();
        for canary in ["canary-secret-pw", "canary-host.invalid", "canary_user", "postgres://"] {
            assert!(!encoded.contains(canary), "{label}: refusal leaked {canary}: {encoded}");
        }
        assert!(ws.store.get_optional(&name).unwrap().is_none(), "{label}: refused connection must not be saved");
        assert!(ws.store.unclaimed_password_accounts().unwrap().is_empty(), "{label}: keychain must not be staged");
    }
}

#[test]
fn committed_removal_keeps_its_cleanup_warning_when_report_retirement_fails() {
    let home = tempfile::tempdir().unwrap();
    let keychain = Arc::new(Refusing::default());
    let ws = Workspace::with_paths(
        Paths { config: home.path().into(), data: home.path().into() },
        keychain.clone(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    );
    ws.connections().add(connection("shop", true)).unwrap();
    let id = ws.connections().id("shop").unwrap();
    let account = ws.store.get("shop").unwrap().password_account.unwrap();
    let reports = ws.paths.reports_dir(&id);
    std::fs::create_dir_all(&reports).unwrap();
    std::fs::write(ws.paths.removed_reports_dir(), "obstruct retirement").unwrap();
    keychain.refuse.store(true, Ordering::SeqCst);

    let result = ws.connections().remove("shop");
    assert_eq!(ws.connections().get("shop").unwrap_err().code, ErrorCode::NotFound);
    assert!(reports.exists());
    let removal = result.expect("metadata already committed");
    let retirement = removal.report_retirement.as_ref().unwrap_err();
    assert_eq!(retirement.code, ErrorCode::Internal);
    assert!(retirement.hint.is_none());
    let warning = removal.warning.clone().expect("cleanup warning must arrive as a value");
    assert!(warning.contains(&account));
    assert!(!warning.contains("example-password"));
    assert_eq!(removal.into_warnings(), [warning, t!("engine.connection.removed_reports_hint")]);
}

fn password_fixture() -> (tempfile::TempDir, crate::Workspace, std::sync::Arc<Refusing>) {
    let home = tempfile::tempdir().unwrap();
    let secrets = std::sync::Arc::new(Refusing::default());
    let roster = std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::POSTGRES]).unwrap());
    let workspace = crate::Workspace::open_in(home.path(), roster).with_secrets(secrets.clone()).unwrap();
    workspace
        .connections()
        .add(NewConnection {
            name: "orders".into(),
            input: "postgres://reader@old.example.test/orders".into(),
            password: Some("fixture-old-password".into()),
            ..Default::default()
        })
        .unwrap();
    (home, workspace, secrets)
}

#[test]
fn replacing_a_displayed_connection_invalidates_a_prompt_before_keychain_io() {
    let (_home, workspace, keychain) = password_fixture();
    let connections = workspace.connections();
    let old = connections.get("orders").unwrap();
    let prompt = connections.displayed(&old.name, &old.preference_scope).unwrap().password_prompt().unwrap();
    connections.replace(connection("orders", false)).unwrap();
    let replacement = workspace.store.get("orders").unwrap();
    *keychain.after_set.lock().unwrap() = Some(Box::new(|| panic!("obsolete prompt reached the keychain")));

    let error = prompt.save(&"password-for-previous-host".into()).unwrap_err();
    assert_eq!(error.detail, culprit_protocol::SessionActionTarget::changed().detail);
    assert!(connections.displayed(&old.name, &old.preference_scope).is_err());
    assert_eq!(workspace.store.get("orders").unwrap(), replacement);
    assert!(keychain.after_set.lock().unwrap().is_some());
}

#[tokio::test]
async fn testing_settings_never_resolves_a_replacement_connections_password() {
    let (_home, workspace, keychain) = password_fixture();
    let connections = workspace.connections();
    let old = connections.get("orders").unwrap();
    connections.replace(connection("orders", true)).unwrap();
    let reads = keychain.reads.load(Ordering::SeqCst);
    let observation = workspace.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let settings = crate::ConnectionSettings { environment: Environment::Local, security: None };
    let request = crate::ProbeRequest::Settings { name: &old.name, settings: &settings };
    let result =
        connections.probe_for_target(request, Some(&old.preference_scope), observation.operation().unwrap()).await;
    let error = result.err().expect("replaced target must be refused");
    assert_eq!(error.detail, culprit_model::error_detail::CollectionStop::SourceChanged.error().detail);
    assert_eq!(keychain.reads.load(Ordering::SeqCst), reads);
}

#[test]
fn replacing_a_connection_defers_old_credential_cleanup_when_durability_is_unknown() {
    let (_home, workspace, secrets) = password_fixture();
    let account = workspace.store.get("orders").unwrap().password_account.unwrap();
    crate::store::FAIL_NEXT_DECLARATION_SYNC.set(true);
    let (saved, cleanup) = workspace
        .connections()
        .replace(NewConnection {
            name: "orders".into(),
            input: "postgres://reader@new.example.test/orders".into(),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(saved.save_warning, Some(crate::ConnectionSaveWarning::DurabilityUnconfirmed));
    assert_eq!(workspace.connections().get("orders").unwrap().host, "new.example.test");
    assert!(cleanup.is_some());
    assert_eq!(secrets.deletions.load(Ordering::SeqCst), 0);
    assert!(secrets.get(&account).unwrap().is_some());
}

#[test]
fn unconfirmed_removal_keeps_reports_and_credentials_available_after_restart() {
    let (_home, workspace, secrets) = password_fixture();
    let row = workspace.store.get("orders").unwrap();
    let account = row.password_account.unwrap();
    let reports = workspace.paths.reports_dir(&row.id);
    std::fs::create_dir_all(&reports).unwrap();
    std::fs::write(reports.join("saved"), "previous").unwrap();
    crate::store::FAIL_NEXT_DECLARATION_SYNC.set(true);
    let removal = workspace.connections().remove("orders").unwrap();
    removal.report_retirement.unwrap();
    assert_eq!(removal.warning, Some(t!("engine.store.sync_unconfirmed")));
    assert!(workspace.store.get_optional("orders").unwrap().is_none());
    assert_eq!(std::fs::read_to_string(reports.join("saved")).unwrap(), "previous");
    assert!(secrets.get(&account).unwrap().is_some());
    assert_eq!(secrets.deletions.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn password_retirement_waits_for_durable_publication_across_reconnects() {
    use crate::store::FAIL_NEXT_DECLARATION_SYNC;

    let (_home, workspace, secrets) = password_fixture();
    let old = workspace.store.get("orders").unwrap();
    let previous = old.password_account.as_deref().unwrap();
    let connections = workspace.connections();
    FAIL_NEXT_DECLARATION_SYNC.set(true);
    let saved = connections.set_password("orders", &"fixture-new-password".into()).unwrap();
    assert_eq!(saved.save_warning, Some(ConnectionSaveWarning::DurabilityUnconfirmed));
    let current = workspace.store.get("orders").unwrap();
    assert_ne!(current.password_account, old.password_account);
    assert_eq!(secrets.deletions.load(Ordering::SeqCst), 0);
    for _ in 0..2 {
        FAIL_NEXT_DECLARATION_SYNC.set(true);
        let spec = connections.saved_spec("orders", &current, None).await.unwrap();
        assert!(spec.password.is_some_and(|password| password.expose_secret() == "fixture-new-password"));
        assert_eq!(secrets.deletions.load(Ordering::SeqCst), 0);
        workspace.store.require_password_destination(&old, previous).unwrap();
        assert!(secrets.get(previous).unwrap().is_some());
    }

    // A previous cleanup could have made retirement visible before its directory sync failed.
    assert!(workspace.store.authorize_password_cleanup(previous).unwrap());
    FAIL_NEXT_DECLARATION_SYNC.set(true);
    connections.saved_spec("orders", &current, None).await.unwrap();
    assert_eq!(secrets.deletions.load(Ordering::SeqCst), 0);
    assert!(secrets.get(previous).unwrap().is_some());

    let spec = connections.saved_spec("orders", &current, None).await.unwrap();
    assert!(spec.password.is_some_and(|password| password.expose_secret() == "fixture-new-password"));
    assert_eq!(secrets.deletions.load(Ordering::SeqCst), 1);
    assert!(secrets.get(previous).unwrap().is_none());
    assert!(workspace.store.unclaimed_password_accounts().unwrap().is_empty());
}

#[test]
fn password_edit_does_not_change_the_replacement_row_or_leave_an_old_secret() {
    let (_home, workspace, secrets) = password_fixture();
    let original = workspace.store.get("orders").unwrap();
    let replacement = StoredConnection {
        id: store::new_connection_id().unwrap(),
        engine: engine_ids::MYSQL,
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

    let error = workspace.connections().set_password("orders", &"fixture-new-password".into()).unwrap_err();
    let expected = culprit_protocol::SessionActionTarget::changed();
    assert_eq!((error.code, error.message), (expected.code, expected.message));
    let saved = workspace.store.get("orders").unwrap();
    assert_eq!(saved.id, replacement_id);
    assert_eq!(saved.engine, engine_ids::MYSQL);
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

    let error = workspace.connections().set_password("orders", &"fixture-new-password".into()).unwrap_err();
    assert_eq!(error.message, culprit_protocol::SessionActionTarget::changed().message);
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

#[test]
fn add_and_replace_reserve_the_generated_report_identity_before_keychain_io() {
    let (_home, workspace, keychain) = password_fixture();
    let before = workspace.store.get("orders").unwrap();
    let original_account = before.password_account.as_deref().unwrap();
    let original_file = std::fs::read(workspace.paths().connections_file()).unwrap();
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for (name, replace) in [("second", false), ("orders", true)] {
        let writes_in_hook = writes.clone();
        *keychain.after_set.lock().unwrap() = Some(Box::new(move || {
            writes_in_hook.fetch_add(1, Ordering::SeqCst);
        }));
        generated_id_test::set(before.id.clone());
        let result = if replace {
            workspace.connections().replace(connection(name, true)).map(|(row, _)| row)
        } else {
            workspace.connections().add(connection(name, true))
        };
        assert_eq!(writes.load(Ordering::SeqCst), 0, "collision reached a keychain write");
        assert_eq!(result.unwrap_err().code, ErrorCode::InvalidInput);
        assert!(keychain.get(original_account).unwrap().is_some(), "original account disappeared");
        assert_eq!(std::fs::read(workspace.paths().connections_file()).unwrap(), original_file);
    }
}

#[test]
fn a_concurrent_writer_cannot_take_a_connection_id_reserved_for_a_password() {
    let (_home, workspace, keychain) = password_fixture();
    let mut competing = workspace.store.get("orders").unwrap();
    let id = store::new_connection_id().unwrap();
    competing.id.clone_from(&id);
    competing.password_account = None;
    let store = Store::new(workspace.paths());
    *keychain.after_set.lock().unwrap() = Some(Box::new(move || {
        assert!(store.put("competing", competing).is_err(), "pending identity was available to another writer");
    }));
    generated_id_test::set(id.clone());

    workspace.connections().add(connection("new-orders", true)).unwrap();
    let created = workspace.store.get("new-orders").unwrap();
    assert_eq!(created.id, id);
    assert!(created.password_account.is_some());
    assert!(workspace.store.get_optional("competing").unwrap().is_none());
}

#[test]
fn a_reopened_store_preserves_the_reserved_normalized_report_key() {
    let (home, workspace, _) = password_fixture();
    let mut competing = workspace.store.get("orders").unwrap();
    competing.password_account = None;
    competing.id = "Reserved-Orders".into();
    let account = workspace
        .store
        .stage_password_account_for("reserved-orders", &Store::password_destination(&competing.spec()).unwrap(), true)
        .unwrap();
    drop(workspace);

    let reopened = Store::new(&Paths { config: home.path().into(), data: home.path().into() });
    let before = std::fs::read(home.path().join("connections.toml")).unwrap();
    assert_eq!(reopened.put("competing", competing.clone()).unwrap_err().code, ErrorCode::InvalidInput);
    assert_eq!(std::fs::read(home.path().join("connections.toml")).unwrap(), before);
    assert_eq!(reopened.unclaimed_password_accounts().unwrap().as_slice(), std::slice::from_ref(&account));
    assert!(reopened.authorize_password_cleanup(&account).unwrap());
    reopened.finish_password_cleanup(&account).unwrap();
    reopened.put("after-cleanup", competing).unwrap();
}

#[tokio::test]
async fn editing_the_declaration_cannot_transfer_or_retire_another_accounts_secret() {
    let (_home, workspace, keychain) = password_fixture();
    workspace.connections().add(connection("other", false)).unwrap();
    let current = workspace.store.get("orders").unwrap();
    let account = current.password_account.unwrap();
    const SENTINEL: &str = "fixture-unrelated-account";
    keychain.secrets.set(SENTINEL, &"fixture-marker".into()).unwrap();
    let file = workspace.paths().connections_file();
    let original = std::fs::read_to_string(&file).unwrap();
    let mut edited: toml::Value = toml::from_str(&original).unwrap();
    edited["connections"]["orders"].as_table_mut().unwrap().remove("password_account");
    edited["connections"]["other"].as_table_mut().unwrap().insert("password_account".into(), account.clone().into());
    std::fs::write(&file, toml::to_string(&edited).unwrap()).unwrap();

    let reads = keychain.reads.load(Ordering::SeqCst);
    let deletes = keychain.deletions.load(Ordering::SeqCst);
    let connections = workspace.connections();
    assert_eq!(connections.provider_in("other", workspace.roster()).await.err().unwrap().code, ErrorCode::InvalidInput);
    connections.try_clean_passwords(None);
    assert_eq!(keychain.reads.load(Ordering::SeqCst), reads);
    assert_eq!(keychain.deletions.load(Ordering::SeqCst), deletes);

    let forged = format!("password_accounts = ['{account}', '{SENTINEL}']\n{original}");
    std::fs::write(&file, forged).unwrap();
    assert_eq!(workspace.store.check_integrity().unwrap_err().code, ErrorCode::InvalidInput);
    connections.try_clean_passwords(None);
    assert_eq!(keychain.deletions.load(Ordering::SeqCst), deletes);
    assert!(keychain.secrets.get(SENTINEL).unwrap().is_some());
}

#[test]
fn a_copied_credential_registry_cannot_authorize_another_workspace() {
    let (_home, original, keychain) = password_fixture();
    let home = tempfile::tempdir().unwrap();
    let copied = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_secrets(keychain.clone())
        .unwrap();
    let from = original.paths().connections_file();
    let to = copied.paths().connections_file();
    crate::private_fs::create_dir(to.parent().unwrap()).unwrap();
    std::fs::copy(&from, &to).unwrap();
    let registry = std::fs::read(from.with_extension("credentials.json")).unwrap();
    crate::private_fs::write_atomic(&to.with_extension("credentials.json"), &registry).unwrap();
    let deletions = keychain.deletions.load(Ordering::SeqCst);
    assert_eq!(copied.store.check_integrity().unwrap_err().code, ErrorCode::InvalidInput);
    copied.connections().try_clean_passwords(None);
    assert_eq!(keychain.deletions.load(Ordering::SeqCst), deletions);
}

#[test]
fn first_credential_issuance_works_without_hard_links() {
    crate::private_fs::WITHOUT_HARD_LINKS.set(true);
    let (_home, workspace, keychain) = password_fixture();
    crate::private_fs::WITHOUT_HARD_LINKS.set(false);
    let path = workspace.paths().connections_file();
    assert!(path.is_file());
    assert!(path.with_extension("credential-key").is_file());
    let account = workspace.store.get("orders").unwrap().password_account.unwrap();
    assert!(keychain.secrets.get(&account).unwrap().is_some());
}

#[test]
fn rng_failure_refuses_to_stage_or_publish_a_password() {
    let (_home, workspace, keychain) = password_fixture();
    let bytes = std::fs::read(workspace.paths().connections_file()).unwrap();
    let account_file = workspace.paths().connections_file().with_extension("credentials.json");
    let accounts = std::fs::read(&account_file).unwrap();
    let touched = Arc::new(AtomicBool::new(false));
    let probe = touched.clone();
    *keychain.after_set.lock().unwrap() = Some(Box::new(move || probe.store(true, Ordering::SeqCst)));
    store::DENY_ID_RANDOMNESS.set(true);
    let add = workspace.connections().add(connection("other", true));
    let edit = workspace.connections().set_password("orders", &"fixture-marker".into());
    store::DENY_ID_RANDOMNESS.set(false);
    for error in [add.unwrap_err(), edit.unwrap_err()] {
        assert_eq!(error.code, ErrorCode::Internal);
        assert_eq!(error.message, culprit_model::t!("engine.agent.no_randomness"));
    }
    assert!(!touched.load(Ordering::SeqCst));
    assert_eq!(std::fs::read(workspace.paths().connections_file()).unwrap(), bytes);
    assert_eq!(std::fs::read(account_file).unwrap(), accounts);
}

#[tokio::test]
async fn a_missing_declaration_does_not_retire_saved_passwords() {
    let (_home, workspace, keychain) = password_fixture();
    let path = workspace.paths().connections_file();
    let original = std::fs::read(&path).unwrap();
    let registry = path.with_extension("credentials.json");
    let authority = std::fs::read(&registry).unwrap();
    let active = workspace.store.get("orders").unwrap().password_account.unwrap();
    let deletes = keychain.deletions.load(Ordering::SeqCst);
    std::fs::remove_file(&path).unwrap();

    let result = workspace.connections().add(connection("other", true));
    assert_eq!(keychain.deletions.load(Ordering::SeqCst), deletes);
    assert_eq!(std::fs::read(registry).unwrap(), authority);
    assert!(result.is_err());
    assert!(!path.exists());

    std::fs::write(&path, original).unwrap();
    assert_eq!(workspace.store.get("orders").unwrap().password_account.as_deref(), Some(active.as_str()));
    assert!(keychain.secrets.get(&active).unwrap().is_some());
}

#[tokio::test]
async fn editing_the_saved_destination_cannot_redirect_a_saved_password() {
    let (_home, workspace, keychain) = password_fixture();
    workspace.connections().rename("orders", "renamed").unwrap();
    let service = workspace.connections();
    let row = workspace.store.get("renamed").unwrap();
    assert!(service.saved_spec("renamed", &row, row.ssh.clone()).await.unwrap().password.is_some());

    let file = workspace.paths().connections_file();
    let before = std::fs::read_to_string(&file).unwrap();
    let reads = keychain.reads.load(Ordering::SeqCst);
    let deletes = keychain.deletions.load(Ordering::SeqCst);
    std::fs::write(&file, before.replace("old.example.test", "changed.example.test")).unwrap();
    let retargeted = workspace.store.get("renamed").unwrap();
    let error = service
        .saved_spec("renamed", &retargeted, retargeted.ssh.clone())
        .await
        .err()
        .expect("an edited destination must not use the saved password");
    assert_eq!(error.code, ErrorCode::AuthFailed);
    assert_eq!(keychain.reads.load(Ordering::SeqCst), reads);
    assert_eq!(keychain.deletions.load(Ordering::SeqCst), deletes);
    workspace.connections().set_password("renamed", &"fixture-reentered-password".into()).unwrap();
    let current = workspace.store.get("renamed").unwrap();
    assert!(service.saved_spec("renamed", &current, current.ssh.clone()).await.unwrap().password.is_some());
}

#[test]
fn the_registry_alone_cannot_schedule_another_workspaces_password_for_deletion() {
    let (_home, first, keychain) = password_fixture();
    let home = tempfile::tempdir().unwrap();
    let second = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_secrets(keychain.clone())
        .unwrap();
    second.connections().add(connection("other", true)).unwrap();
    let foreign = second.store.get("other").unwrap().password_account.unwrap();
    let from = second.paths().connections_file().with_extension("credentials.json");
    let to = first.paths().connections_file().with_extension("credentials.json");
    let own: serde_json::Value = serde_json::from_slice(&std::fs::read(&to).unwrap()).unwrap();
    let other: serde_json::Value = serde_json::from_slice(&std::fs::read(from).unwrap()).unwrap();
    let mut forged = own;
    forged["accounts"][&foreign] = other["accounts"][&foreign].clone();
    std::fs::write(&to, serde_json::to_vec(&forged).unwrap()).unwrap();
    let before = keychain.deletions.load(Ordering::SeqCst);
    first.connections().try_clean_passwords(None);
    assert_eq!(keychain.deletions.load(Ordering::SeqCst), before);
    assert!(first.store.check_integrity().is_err());
    assert!(keychain.secrets.get(&foreign).unwrap().is_some());
}

#[test]
fn ambiguous_and_oversized_password_registries_cannot_reach_the_keychain() {
    let (_home, workspace, keychain) = password_fixture();
    let path = workspace.paths().connections_file().with_extension("credentials.json");
    let original = std::fs::read_to_string(&path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&original).unwrap();
    let row = workspace.store.get("orders").unwrap();
    let account = row.password_account.unwrap();
    let entry = &parsed["accounts"][&account];
    let version = &parsed["format"];
    let workspace_id = &parsed["workspace"];
    let duplicate = format!(
        "{{\"format\":{version},\"workspace\":{workspace_id},\"accounts\":{{\"{account}\":{entry},\"{account}\":{entry}}}}}"
    );
    let mut wrong_version = parsed;
    wrong_version["format"] = 2.into();
    let padded = format!("{}{}", original, " ".repeat(4 * 1024 * 1024));
    let before = keychain.deletions.load(Ordering::SeqCst);
    let reads = keychain.reads.load(Ordering::SeqCst);
    for invalid in [duplicate, wrong_version.to_string(), padded] {
        std::fs::write(&path, invalid).unwrap();
        assert_eq!(workspace.store.check_integrity().unwrap_err().code, ErrorCode::InvalidInput);
        workspace.connections().try_clean_passwords(None);
        assert_eq!(keychain.deletions.load(Ordering::SeqCst), before);
        assert_eq!(keychain.reads.load(Ordering::SeqCst), reads);
    }
    std::fs::write(&path, &original).unwrap();
    assert!(workspace.store.check_integrity().is_ok());
}

#[cfg(unix)]
#[test]
fn a_linked_registry_cannot_select_or_retire_passwords() {
    let (_home, workspace, keychain) = password_fixture();
    let path = workspace.paths().connections_file().with_extension("credentials.json");
    let original = path.with_extension("original");
    std::fs::rename(&path, &original).unwrap();
    std::os::unix::fs::symlink(&original, &path).unwrap();
    let deletes = keychain.deletions.load(Ordering::SeqCst);
    let reads = keychain.reads.load(Ordering::SeqCst);
    assert!(workspace.store.check_integrity().is_err());
    workspace.connections().try_clean_passwords(None);
    assert_eq!(keychain.deletions.load(Ordering::SeqCst), deletes);
    assert_eq!(keychain.reads.load(Ordering::SeqCst), reads);
}

#[test]
fn password_cleanup_rechecks_the_declaration_and_a_retired_account_stays_unusable() {
    let (_home, workspace, keychain) = password_fixture();
    let path = workspace.paths().connections_file();
    let store = Store::new(workspace.paths());
    let saved = std::fs::read(&path).unwrap();
    let account = store.get("orders").unwrap().password_account.unwrap();

    store.update("orders", |row| row.password_account = None).unwrap();
    assert_eq!(store.unclaimed_password_accounts().unwrap().as_slice(), std::slice::from_ref(&account));
    std::fs::write(&path, &saved).unwrap();
    assert!(!store.authorize_password_cleanup(&account).unwrap());
    assert_eq!(keychain.deletions.load(Ordering::SeqCst), 0);

    store.update("orders", |row| row.password_account = None).unwrap();
    assert!(store.authorize_password_cleanup(&account).unwrap());
    std::fs::write(&path, &saved).unwrap();
    let reopened = Store::new(workspace.paths());
    assert_eq!(reopened.check_integrity().unwrap_err().code, ErrorCode::InvalidInput);
    assert_eq!(keychain.deletions.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn password_env_is_not_read_during_merge_before_driver_and_auth_validation() {
    let roster = culprit_portable_roster::builtin_roster();
    let draft = NewConnection {
        name: "env-order".into(),
        input: "postgres://reader@db.invalid:5432/shop".into(),
        password_env: Some("PATH".into()),
        auth: Some(AuthKind::PASSWORD),
        ..Default::default()
    };
    let (merged, _) = parse_draft_identity(&draft, &roster).unwrap();
    assert!(
        merged.password.is_none(),
        "parse_draft_identity must not read password_env before driver and auth validation"
    );

    // Valid Postgres PASSWORD draft probe still resolves password_env after validation.
    let home = tempfile::tempdir().unwrap();
    let observed_password = Arc::new(std::sync::Mutex::new(None));
    let capture = observed_password.clone();
    let ws = Workspace::open_in(home.path(), Arc::new(roster))
        .with_provider(
            engine_ids::POSTGRES,
            crate::ProviderRegistration::new(
                engine_ids::POSTGRES,
                Arc::new(move |spec, _| {
                    *capture.lock().unwrap() = spec.password.as_ref().map(|s| s.expose_secret().to_owned());
                    Err(Error::internal("reached validated factory"))
                }),
                crate::ProviderConstructionPolicy::DeferredNativeWork,
                vec![],
            )
            .unwrap(),
        )
        .unwrap();
    let observation = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let call =
        ws.connections().probe(crate::ProbeRequest::Draft(&draft), observation.operation().unwrap()).await.unwrap();
    assert!(call.into_result().is_err());
    assert_eq!(observed_password.lock().unwrap().as_deref(), std::env::var("PATH").ok().as_deref());
}

#[tokio::test]
async fn target_establishment_precedes_password_tls_ssh_and_keychain_work_and_remove_cleans_orphans() {
    use culprit_protocol::ConnectionSecurity;

    static NO_DRIVER_ID: culprit_model::EngineId = culprit_model::EngineId::from_static("fixture-order-nodriver");
    static NO_DRIVER_PROFILE: std::sync::OnceLock<&'static culprit_model::Profile> = std::sync::OnceLock::new();
    let nodriver_profile = *NO_DRIVER_PROFILE.get_or_init(|| {
        let base = culprit_portable_roster::builtin_roster().require(&engine_ids::MSSQL).unwrap().spec();
        Box::leak(Box::new(culprit_model::Profile {
            id: &NO_DRIVER_ID,
            debug_name: "FixtureOrderNoDriver",
            products: base.products,
            connection: base.connection,
            plan: base.plan,
            grammar: base.grammar,
            wire_sql_syntax: base.wire_sql_syntax,
            catalog: base.catalog,
            capabilities: base.capabilities,
            reporting: base.reporting,
        }))
    });

    let home = tempfile::tempdir().unwrap();
    let keychain = Arc::new(Refusing::default());
    let nodriver_roster = Arc::new(culprit_model::Roster::new([nodriver_profile], &[&NO_DRIVER_ID]).unwrap());
    let seeder = Workspace::open_in(home.path(), nodriver_roster.clone())
        .with_secrets(keychain.clone())
        .unwrap()
        .with_provider(
            NO_DRIVER_ID.clone(),
            crate::ProviderRegistration::new(
                NO_DRIVER_ID.clone(),
                Arc::new(|_, _| Err(Error::internal("seeder factory must not run"))),
                crate::ProviderConstructionPolicy::DeferredNativeWork,
                vec![],
            )
            .unwrap(),
        )
        .unwrap();
    seeder
        .connections()
        .add(NewConnection {
            name: "nodriver-saved".into(),
            input: "Server=db.invalid,1433;Database=shop;User ID=reader;Password=seed-pw".into(),
            engine: Some(NO_DRIVER_ID.clone()),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    let seeded_account = seeder.store.get("nodriver-saved").unwrap().password_account.unwrap();
    assert!(keychain.secrets.get(&seeded_account).unwrap().is_some());

    // Workspace with NO driver installed for NO_DRIVER_ID.
    let ws = Workspace::open_in(home.path(), nodriver_roster).with_secrets(keychain.clone()).unwrap();
    let bad_ssh =
        culprit_protocol::connection::SshConfig { destination: "host;bad".into(), port: None, identity_file: None };
    let bad_security = ConnectionSecurity { ca_certificate: Some("/nonexistent/ca.pem".into()), ..Default::default() };

    // 1. Draft paths must fail on missing driver (Unsupported) BEFORE password-vs-kind, TLS, or SSH (InvalidInput).
    let nodriver_draft = || NewConnection {
        name: "draft-nodriver".into(),
        input: "Server=db.invalid,1433;Database=shop;User ID=reader;Password=pw".into(),
        engine: Some(NO_DRIVER_ID.clone()),
        auth: Some(AuthKind::NONE),
        security: Some(bad_security.clone()),
        ssh: Some(bad_ssh.clone()),
        ..Default::default()
    };
    assert_eq!(ws.connections().add(nodriver_draft()).unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(ws.connections().validate_draft(&nodriver_draft()).unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(ws.connections().validate_password_draft(&nodriver_draft()).unwrap_err().code, ErrorCode::Unsupported);
    let obs = ws.begin_provider_read(ProviderReadKind::Probe).unwrap();
    assert_eq!(
        ws.connections()
            .probe(crate::ProbeRequest::Draft(&nodriver_draft()), obs.operation().unwrap())
            .await
            .unwrap()
            .into_result()
            .unwrap_err()
            .code,
        ErrorCode::Unsupported
    );

    // 2. With MSSQL driver present, unsupported auth kind (NONE) must fail (Unsupported) BEFORE password-vs-kind, TLS, or SSH.
    let full_home = tempfile::tempdir().unwrap();
    let full = Workspace::open_in(full_home.path(), Arc::new(culprit_portable_roster::builtin_roster()))
        .with_secrets(keychain.clone())
        .unwrap();
    let unsupported_mssql_draft = || NewConnection {
        name: "mssql-none".into(),
        input: "mssql://reader:pw@db.invalid:1433/shop".into(),
        auth: Some(AuthKind::NONE),
        security: Some(bad_security.clone()),
        ssh: Some(bad_ssh.clone()),
        ..Default::default()
    };
    assert_eq!(full.connections().add(unsupported_mssql_draft()).unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(full.connections().validate_draft(&unsupported_mssql_draft()).unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(
        full.connections().validate_password_draft(&unsupported_mssql_draft()).unwrap_err().code,
        ErrorCode::Unsupported
    );
    let obs = full.begin_provider_read(ProviderReadKind::Probe).unwrap();
    assert_eq!(
        full.connections()
            .probe(crate::ProbeRequest::Draft(&unsupported_mssql_draft()), obs.operation().unwrap())
            .await
            .unwrap()
            .into_result()
            .unwrap_err()
            .code,
        ErrorCode::Unsupported
    );

    // 3. replace_connection_in with password_env or token kind must NOT save or run keychain cleanup when no driver is installed.
    let deletes_before = keychain.deletions.load(Ordering::SeqCst);
    for replacement in [
        NewConnection {
            name: "nodriver-saved".into(),
            input: "Server=db.invalid,1433;Database=shop;User ID=reader".into(),
            engine: Some(NO_DRIVER_ID.clone()),
            password_env: Some("PATH".into()),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        },
        NewConnection {
            name: "nodriver-saved".into(),
            input: "Server=db.invalid,1433;Database=shop;User ID=reader".into(),
            engine: Some(NO_DRIVER_ID.clone()),
            auth: Some(AuthKind::ENTRA),
            ..Default::default()
        },
    ] {
        assert_eq!(ws.connections().replace(replacement).unwrap_err().code, ErrorCode::Unsupported);
    }
    assert_eq!(
        keychain.deletions.load(Ordering::SeqCst),
        deletes_before,
        "missing driver must not trigger keychain cleanup"
    );
    assert!(keychain.secrets.get(&seeded_account).unwrap().is_some());

    // 4. set_ssh and set_connection_settings must check driver AND auth kind BEFORE SSH/TLS validation.
    let bad_settings = crate::ConnectionSettings {
        environment: culprit_model::Environment::Development,
        security: Some(bad_security.clone()),
    };
    assert_eq!(
        ws.connections().set_ssh("nodriver-saved", Some(bad_ssh.clone())).unwrap_err().code,
        ErrorCode::Unsupported
    );
    assert_eq!(
        ws.connections().set_settings("nodriver-saved", &bad_settings).unwrap_err().code,
        ErrorCode::Unsupported
    );

    full.connections()
        .add(NewConnection {
            name: "mssql-legacy".into(),
            input: "mssql://reader@db.invalid:1433/shop".into(),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    full.store.update("mssql-legacy", |row| row.auth = AuthKind::NONE).unwrap();
    assert_eq!(full.connections().set_ssh("mssql-legacy", Some(bad_ssh)).unwrap_err().code, ErrorCode::Unsupported);
    assert_eq!(
        full.connections().set_settings("mssql-legacy", &bad_settings).unwrap_err().code,
        ErrorCode::Unsupported
    );

    // 5. remove_connection intentionally cleans up orphaned keychain secrets even when the engine is no longer admitted.
    full.connections()
        .add(NewConnection {
            name: "pg-orphan".into(),
            input: "postgres://reader:orphan-pw@db.invalid:5432/shop".into(),
            auth: Some(AuthKind::PASSWORD),
            ..Default::default()
        })
        .unwrap();
    let orphan_account = full.store.get("pg-orphan").unwrap().password_account.unwrap();
    assert!(keychain.secrets.get(&orphan_account).unwrap().is_some());
    let sqlite_only = Workspace::open_in(
        full_home.path(),
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
    )
    .with_secrets(keychain.clone())
    .unwrap();
    let deletes_before_rm = keychain.deletions.load(Ordering::SeqCst);
    let removed = sqlite_only.connections().remove("pg-orphan").unwrap();
    assert!(removed.warning.is_none());
    assert!(keychain.deletions.load(Ordering::SeqCst) > deletes_before_rm);
    assert!(keychain.secrets.get(&orphan_account).unwrap().is_none());
}

#[tokio::test]
async fn import_reviewed_save_normal_provider_and_draft_validators_enforce_target_and_order() {
    use culprit_protocol::ConnectionSecurity;

    static NO_DRIVER_4A_ID: culprit_model::EngineId = culprit_model::EngineId::from_static("fixture-4a-nodriver");
    static NO_DRIVER_4A_PROFILE: std::sync::OnceLock<&'static culprit_model::Profile> = std::sync::OnceLock::new();
    let nodriver_profile = *NO_DRIVER_4A_PROFILE.get_or_init(|| {
        let base = culprit_portable_roster::builtin_roster().require(&engine_ids::MSSQL).unwrap().spec();
        Box::leak(Box::new(culprit_model::Profile {
            id: &NO_DRIVER_4A_ID,
            debug_name: "Fixture4aNoDriver",
            products: base.products,
            connection: base.connection,
            plan: base.plan,
            grammar: base.grammar,
            wire_sql_syntax: base.wire_sql_syntax,
            catalog: base.catalog,
            capabilities: base.capabilities,
            reporting: base.reporting,
        }))
    });

    // 1. import_connections must check driver & auth support BEFORE host/TLS validation and saving.
    let home = tempfile::tempdir().unwrap();
    let nodriver_roster = Arc::new(culprit_model::Roster::new([nodriver_profile], &[&NO_DRIVER_4A_ID]).unwrap());
    let nodriver_ws = Workspace::open_in(home.path(), nodriver_roster);
    let nodriver_candidate = crate::import::ImportCandidate {
        candidate_id: None,
        alias: "imp-nodriver".into(),
        source: crate::import::ImportSource::Ads,
        origin: "imp-nodriver".into(),
        file: "settings.json".into(),
        engine: NO_DRIVER_4A_ID.clone(),
        environment: culprit_model::Environment::Development,
        host: " ".into(), // invalid host must NOT mask missing driver
        port: Some(1433),
        database: Some("shop".into()),
        user: Some("reader".into()),
        auth: AuthKind::PASSWORD,
        options: Default::default(),
        options_not_imported: Vec::new(),
        unnamed_options_not_imported: 0,
        note: None,
        saved_as: None,
        review: None,
    };
    let err = nodriver_ws.connections().save_imports(&[nodriver_candidate]).unwrap_err();
    assert_eq!(err.code, ErrorCode::Unsupported, "import_connections must refuse missing driver before host/TLS");
    assert!(nodriver_ws.store.list().unwrap().is_empty());

    let full_home = tempfile::tempdir().unwrap();
    let full = Workspace::open_in(full_home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let bad_auth_candidate = crate::import::ImportCandidate {
        candidate_id: None,
        alias: "imp-bad-auth".into(),
        source: crate::import::ImportSource::Ads,
        origin: "imp-bad-auth".into(),
        file: "settings.json".into(),
        engine: engine_ids::MSSQL,
        environment: culprit_model::Environment::Development,
        host: " ".into(),
        port: Some(1433),
        database: Some("shop".into()),
        user: Some("reader".into()),
        auth: AuthKind::NONE,
        options: Default::default(),
        options_not_imported: Vec::new(),
        unnamed_options_not_imported: 0,
        note: None,
        saved_as: None,
        review: None,
    };
    let err = full.connections().save_imports(&[bad_auth_candidate]).unwrap_err();
    assert_eq!(err.code, ErrorCode::Unsupported, "import_connections must refuse unsupported auth before host/TLS");
    assert!(full.store.list().unwrap().is_empty());

    // save_reviewed_rows must enforce roster admission, driver, auth, and route security.
    let mut bad_tls_row = crate::store::StoredConnection {
        id: String::new(),
        generation: String::new(),
        engine: engine_ids::POSTGRES,
        environment: culprit_model::Environment::Production,
        host: "db.example.invalid".into(),
        port: Some(5432),
        database: Some("shop".into()),
        user: Some("reader".into()),
        auth: AuthKind::PASSWORD,
        password_env: None,
        password_account: None,
        options: std::collections::BTreeMap::from([
            ("sslmode".into(), "disable".into()),
            ("sslrootcert".into(), "/test/ca.pem".into()),
        ]),
        ssh: None,
        agent: None,
        query_log: None,
        no_query_log: false,
    };
    let err =
        full.connections().save_reviewed_rows(vec![("bad-tls".into(), bad_tls_row.clone())], &mut || {}).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput, "save_reviewed_rows must validate route security");
    assert!(full.store.list().unwrap().is_empty());

    bad_tls_row.options.clear();
    let sqlite_home = tempfile::tempdir().unwrap();
    let sqlite_ws = Workspace::open_in(
        sqlite_home.path(),
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
    );
    let err =
        sqlite_ws.connections().save_reviewed_rows(vec![("excluded-pg".into(), bad_tls_row)], &mut || {}).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput, "save_reviewed_rows must enforce self.roster");
    assert!(sqlite_ws.store.list().unwrap().is_empty());

    // 2. normal_provider_on must use caller's admitted ResolvedEngine rather than dropping it via None.
    let route_home = tempfile::tempdir().unwrap();
    let pg_owner = culprit_portable_roster::builtin_roster().require(&engine_ids::POSTGRES).unwrap();
    let opened = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let make_pg_driver = || {
        let opened_flag = opened.clone();
        crate::ProviderRegistration::new(
            engine_ids::POSTGRES,
            Arc::new(move |_, _| {
                opened_flag.store(true, Ordering::SeqCst);
                Err(Error::new(ErrorCode::ConnectionFailed, "driver-reached"))
            }),
            crate::ProviderConstructionPolicy::DeferredNativeWork,
            vec![],
        )
        .unwrap()
    };
    let registration_err = Workspace::open_in(
        route_home.path(),
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
    )
    .with_provider(engine_ids::POSTGRES, make_pg_driver())
    .err()
    .expect("with_provider must refuse registering an engine outside the workspace roster");
    assert_eq!(registration_err.code, ErrorCode::InvalidInput);
    let mut sqlite_with_pg_driver = Workspace::open_in(
        route_home.path(),
        Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()),
    );
    // Direct push exists only to exercise normal_provider_on's second check after with_provider's front-door refusal.
    sqlite_with_pg_driver.providers.push((engine_ids::POSTGRES, make_pg_driver()));
    let seeded_pg = crate::store::StoredConnection {
        id: "id-pg-route".into(),
        generation: String::new(),
        engine: engine_ids::POSTGRES,
        environment: culprit_model::Environment::Development,
        host: "db.example.invalid".into(),
        port: Some(5432),
        database: Some("shop".into()),
        user: Some("reader".into()),
        auth: AuthKind::PASSWORD,
        password_env: None,
        password_account: None,
        options: Default::default(),
        ssh: None,
        agent: None,
        query_log: None,
        no_query_log: false,
    };
    sqlite_with_pg_driver.store.put("pg-route", seeded_pg).unwrap();
    let route = sqlite_with_pg_driver.connections().saved_route("pg-route").unwrap();
    let obs = sqlite_with_pg_driver.begin_provider_read(ProviderReadKind::Probe).unwrap();
    let err = sqlite_with_pg_driver
        .connections()
        .normal_provider_on(&route, pg_owner, &obs.operation().unwrap())
        .await
        .err()
        .expect("fixture driver returns Unavailable");
    assert!(opened.load(Ordering::SeqCst), "normal_provider_on dropped admitted engine instead of using it: {err:?}");
    assert_eq!(err.code, ErrorCode::ConnectionFailed);

    // 3. Draft validators must validate connection name and (for password draft) password auth BEFORE TLS/SSH.
    let bad_ssh =
        culprit_protocol::connection::SshConfig { destination: "host;bad".into(), port: None, identity_file: None };
    let bad_security = ConnectionSecurity {
        mode: Some("disable".into()),
        ca_certificate: Some("/test/ca.pem".into()),
        ..Default::default()
    };
    let bad_name_draft = NewConnection {
        name: "../bad-name".into(),
        input: "postgres://reader@db.invalid:5432/shop".into(),
        auth: Some(AuthKind::PASSWORD),
        security: Some(bad_security.clone()),
        ssh: Some(bad_ssh.clone()),
        ..Default::default()
    };
    let expected_name_err = crate::store::validate_name(&bad_name_draft.name).unwrap_err();
    assert_eq!(full.connections().validate_draft(&bad_name_draft).unwrap_err().message, expected_name_err.message);
    assert_eq!(
        full.connections().validate_password_draft(&bad_name_draft).unwrap_err().message,
        expected_name_err.message
    );

    let entra_with_bad_tls_and_ssh = NewConnection {
        name: "pg-entra-bad-tls".into(),
        input: "postgres://reader@db.invalid:5432/shop".into(),
        auth: Some(AuthKind::ENTRA),
        security: Some(bad_security),
        ssh: Some(bad_ssh),
        ..Default::default()
    };
    let pw_err = full.connections().validate_password_draft(&entra_with_bad_tls_and_ssh).unwrap_err();
    assert_eq!(
        pw_err.message,
        culprit_model::t!("engine.connection.not_password_auth", name = "pg-entra-bad-tls"),
        "validate_connection_password_draft_in must reject non-password auth before TLS/SSH checks"
    );
}

#[test]
fn import_connections_never_coerces_aws_iam_and_refuses_unsupported_engine_auth() {
    let home = tempfile::tempdir().unwrap();
    let ws = Workspace::open_in(home.path(), Arc::new(culprit_portable_roster::builtin_roster()));
    let make_candidate = |alias: &str, engine: EngineId, host: &str, auth: AuthKind| crate::import::ImportCandidate {
        candidate_id: None,
        alias: alias.into(),
        source: crate::import::ImportSource::Dbeaver,
        origin: alias.into(),
        file: "data-sources.json".into(),
        engine,
        environment: culprit_model::Environment::Development,
        host: host.into(),
        port: None,
        database: Some("shop".into()),
        user: Some("reader".into()),
        auth,
        options: Default::default(),
        options_not_imported: Vec::new(),
        unnamed_options_not_imported: 0,
        note: None,
        saved_as: None,
        review: None,
    };

    // R44a-H2: supported engines keep AWS_IAM verbatim (never coerced to PASSWORD).
    for (alias, engine, host) in [
        ("pg-iam", engine_ids::POSTGRES, "orders.abc.us-east-1.rds.amazonaws.com"),
        ("mysql-iam", engine_ids::MYSQL, "events.abc.us-east-1.rds.amazonaws.com"),
    ] {
        let row = make_candidate(alias, engine, host, AuthKind::AWS_IAM);
        let saved = ws.connections().save_imports(&[row]).expect("supported AWS_IAM import must succeed");
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].auth, AuthKind::AWS_IAM, "{alias} info must retain AWS_IAM");
        let stored = ws.store.get(alias).unwrap();
        assert_eq!(stored.auth, AuthKind::AWS_IAM, "{alias} stored row must retain AWS_IAM");
    }

    // R44a-H2 / R47a-H5: engines that do not support AWS_IAM refuse it with each engine's declared refusal code
    // (never coerce to PASSWORD).
    for (alias, engine, host) in [
        ("mssql-iam", engine_ids::MSSQL, "reports.abc.us-east-1.rds.amazonaws.com"),
        ("yb-iam", engine_ids::YUGABYTE, "yb.example.invalid"),
        ("ch-iam", engine_ids::CLICKHOUSE, "ch.example.invalid"),
    ] {
        let expected_code = ws
            .roster()
            .require(&engine)
            .unwrap()
            .spec()
            .require_auth_kind(AuthKind::AWS_IAM.as_str(), "")
            .unwrap_err()
            .code;
        let row = make_candidate(alias, engine, host, AuthKind::AWS_IAM);
        let err = ws
            .connections()
            .save_imports(&[row])
            .err()
            .unwrap_or_else(|| panic!("{alias}: unsupported AWS_IAM must be refused"));
        assert_eq!(err.code, expected_code, "{alias}");
        assert!(ws.store.get(alias).is_err(), "{alias} must not be stored on refusal");
    }
}
