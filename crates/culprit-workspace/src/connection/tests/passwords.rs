use super::super::*;
use crate::{Workspace, secrets};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// A keychain that refuses deletes while `refuse` is set, as one does when the person denies its prompt.
#[derive(Default)]
struct Refusing {
    secrets: secrets::Memory,
    refuse: AtomicBool,
}

impl SecretStore for Refusing {
    fn get(&self, account: &str) -> Result<Option<Secret>> {
        self.secrets.get(account)
    }
    fn set(&self, account: &str, secret: &Secret) -> Result<()> {
        self.secrets.set(account, secret)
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
    let reports = ws.paths.reports_dir(&old_id);
    std::fs::create_dir_all(&reports).unwrap();
    std::fs::write(reports.join("latest.json"), "saved report").unwrap();

    keychain.refuse.store(true, Ordering::SeqCst);
    ws.rename_connection("shop", "shop-renamed").unwrap();
    let removal = ws.remove_connection("shop-renamed").unwrap();
    removal.report_retirement.unwrap();
    let warning = removal.warning.unwrap();
    assert!(warning.contains(&old_id));
    assert!(warning.contains(crate::secrets::KEYCHAIN_SERVICE));
    assert!(!warning.contains("example-password"));
    assert_eq!(ws.connection("shop-renamed").unwrap_err().code, ErrorCode::NotFound);
    assert!(
        keychain.get(&old_id).unwrap().as_ref().map(Secret::expose_secret) == Some("example-password"),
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

    keychain.refuse.store(true, Ordering::SeqCst);
    let (connection, warning) = ws.replace_connection(connection("shop", false)).unwrap();
    let warning = warning.unwrap();
    assert!(warning.contains(&old_id));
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
        assert_eq!((saved.auth, saved.password_saved), (AuthKind::Entra, Some(true)));
        assert!(keychain.get(&saved.id).unwrap().is_some());
        keychain.refuse.store(true, Ordering::SeqCst);

        let warning = if replacing {
            ws.replace_connection(connection("shop", false)).unwrap().1
        } else {
            ws.remove_connection("shop").unwrap().warning
        };
        let warning = warning.expect("cleanup must attempt to delete the saved password");
        assert!(warning.contains(&saved.id));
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
    assert!(warning.contains(&id));
    assert!(!warning.contains("example-password"));
}
