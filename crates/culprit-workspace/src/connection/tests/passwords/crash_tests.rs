//! The fake keychain persists only which fixture write reached an account, never the secret it received.

use super::super::*;
use crate::Workspace;
use culprit_model::{
    Environment, Secret,
    error::{Error, Result},
};
#[allow(clippy::disallowed_types, reason = "test fixture spawns a child process")]
use std::process::Command;
use std::{
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

const CHILD_HOME: &str = "CULPRIT_PASSWORD_CRASH_FIXTURE_HOME";
const READY: &str = "fixture-account-staged";
const ORIGINAL: &str = "original-write";
const STAGED: &str = "staged-write";

struct DiskKeychain {
    root: PathBuf,
    marker: &'static str,
    reads: Mutex<Vec<String>>,
    after_set: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    after_delete: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    fail_deletion: AtomicBool,
}

impl DiskKeychain {
    fn new(home: &Path, marker: &'static str) -> Self {
        let root = home.join("fixture-keychain");
        std::fs::create_dir_all(&root).unwrap();
        Self {
            root,
            marker,
            reads: Mutex::default(),
            after_set: Mutex::default(),
            after_delete: Mutex::default(),
            fail_deletion: AtomicBool::new(false),
        }
    }

    fn markers(&self) -> Vec<String> {
        let mut markers = std::fs::read_dir(&self.root)
            .unwrap()
            .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect::<Vec<_>>();
        markers.sort();
        markers
    }
}

impl SecretStore for DiskKeychain {
    fn get(&self, account: &str) -> Result<Option<Secret>> {
        match std::fs::read_to_string(self.root.join(account)) {
            Ok(marker) => {
                self.reads.lock().unwrap().push(marker);
                Ok(Some("fixture-credential".into()))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Error::internal(error.to_string())),
        }
    }

    fn set(&self, account: &str, _: &Secret) -> Result<()> {
        std::fs::write(self.root.join(account), self.marker).map_err(|error| Error::internal(error.to_string()))?;
        let hook = self.after_set.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<()> {
        let hook = self.after_delete.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        if self.fail_deletion.load(Ordering::Acquire) {
            return Err(Error::internal("Fixture cleanup was refused"));
        }
        match std::fs::remove_file(self.root.join(account)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(Error::internal(error.to_string())),
        }
    }
}

fn open(home: &Path, keychain: Arc<DiskKeychain>) -> Workspace {
    Workspace::open_in(home, Arc::new(culprit_portable_roster::builtin_roster())).with_secrets(keychain).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum InitialCredential {
    Saved,
    Environment,
    None,
}

fn setup(home: &Path, initial: InitialCredential) {
    let ws = open(home, Arc::new(DiskKeychain::new(home, ORIGINAL)));
    ws.connections()
        .add(NewConnection {
            name: "orders".into(),
            input: "postgres://reader@fixture.invalid/orders".into(),
            password: matches!(initial, InitialCredential::Saved).then(|| "fixture-credential".into()),
            password_env: matches!(initial, InitialCredential::Environment).then(|| "PATH".into()),
            ..Default::default()
        })
        .unwrap();
}

async fn read_cold(home: &Path) -> Vec<String> {
    let keychain = Arc::new(DiskKeychain::new(home, ORIGINAL));
    let workspace = open(home, keychain.clone());
    let row = workspace.store.get("orders").unwrap();
    workspace.connections().resolve_secrets_in("orders", &row, &mut row.spec(), None).await.unwrap();
    keychain.reads.lock().unwrap().clone()
}

#[test]
fn password_crash_child() {
    let Some(home) = std::env::var_os(CHILD_HOME).map(PathBuf::from) else { return };
    let keychain = Arc::new(DiskKeychain::new(&home, STAGED));
    *keychain.after_set.lock().unwrap() = Some(Box::new(|| {
        println!("\n{READY}");
        std::io::stdin().read_exact(&mut [0]).unwrap();
    }));
    let workspace = open(&home, keychain);
    workspace.connections().set_password("orders", &"fixture-credential".into()).unwrap();
}

struct Writer(Child);
impl Drop for Writer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[allow(clippy::disallowed_types, reason = "test fixture spawns a child process")]
async fn password_crash_never_publishes_the_staged_account_and_cold_recovery_cleans_it() {
    let test = concat!(module_path!(), "::password_crash_child");
    let test = test.split_once("::").unwrap().1;
    for initial in [InitialCredential::Saved, InitialCredential::Environment, InitialCredential::None] {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path();
        setup(home, initial);
        let mut child = Writer(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test, "--nocapture"])
                .env(CHILD_HOME, home)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let output = BufReader::new(child.0.stdout.take().unwrap());
        assert!(output.lines().any(|line| line.unwrap() == READY), "child did not reach the post-write seam");
        let while_pending = read_cold(home).await;
        drop(child);
        let after_restart = read_cold(home).await;
        let markers = DiskKeychain::new(home, ORIGINAL).markers();
        let expected = if matches!(initial, InitialCredential::Saved) { vec![ORIGINAL] } else { Vec::new() };
        assert_eq!(while_pending, expected, "reader selected a never-committed account during {initial:?}");
        assert_eq!(after_restart, expected, "reader selected a never-committed account after {initial:?} restarted");
        assert_eq!(markers, expected, "restart did not retire the abandoned account for {initial:?}");
    }
}

#[tokio::test]
async fn conflicting_metadata_with_failed_cleanup_never_changes_the_selected_credential() {
    let directory = tempfile::tempdir().unwrap();
    let home = directory.path();
    setup(home, InitialCredential::Saved);
    let keychain = Arc::new(DiskKeychain::new(home, STAGED));
    let workspace = open(home, keychain.clone());
    workspace
        .connections()
        .add(NewConnection {
            name: "other".into(),
            input: "postgres://reader@fixture.invalid/other".into(),
            ..Default::default()
        })
        .unwrap();
    let store = crate::store::Store::new(workspace.paths());
    *keychain.after_set.lock().unwrap() = Some(Box::new(move || {
        store.update("orders", |row| row.environment = Environment::Production).unwrap();
    }));
    let store = crate::store::Store::new(workspace.paths());
    *keychain.after_delete.lock().unwrap() = Some(Box::new(move || {
        // Synchronous re-entry would wait for the store lock if cleanup held it while deleting.
        store.update("other", |row| row.environment = Environment::Staging).unwrap();
    }));
    keychain.fail_deletion.store(true, Ordering::Release);
    let error = workspace.connections().set_password("orders", &"fixture-credential".into()).unwrap_err();
    assert_eq!(error.message, culprit_protocol::SessionActionTarget::changed().message);
    assert_eq!(workspace.connections().get("other").unwrap().environment, Environment::Staging);
    let row = workspace.store.get("orders").unwrap();
    workspace.connections().resolve_secrets_in("orders", &row, &mut row.spec(), None).await.unwrap();
    assert_eq!(*keychain.reads.lock().unwrap(), [ORIGINAL]);
    assert_eq!(keychain.markers(), [ORIGINAL, STAGED]);
    assert_eq!(read_cold(home).await, [ORIGINAL]);
    assert_eq!(keychain.markers(), [ORIGINAL]);
}

#[tokio::test]
async fn committed_password_keeps_its_new_account_when_retirement_needs_recovery() {
    let directory = tempfile::tempdir().unwrap();
    let home = directory.path();
    setup(home, InitialCredential::Saved);
    let keychain = Arc::new(DiskKeychain::new(home, STAGED));
    let workspace = open(home, keychain.clone());
    keychain.fail_deletion.store(true, Ordering::Release);
    assert!(workspace.connections().set_password("orders", &"fixture-credential".into()).unwrap().has_secret);
    assert_eq!(keychain.markers(), [ORIGINAL, STAGED]);
    assert_eq!(read_cold(home).await, [STAGED]);
    assert_eq!(keychain.markers(), [STAGED]);
}
