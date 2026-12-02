use super::workspace::home;
use culprit_auth::{BearerTokenProvider, CredentialResolver, DatabaseTokenProvider, PasswordCredential};
use culprit_collector::outbox::Outbox;
use culprit_core::{Result, Secret, error::local_operation_error_detail, telemetry::OutboxLimits};
use culprit_notify::{
    AlertBatchInput, AlertEvaluator, DeduplicationState, DeduplicationStore, DurableFileDeduplicationStore,
    NotificationRoute, RecordedTransport,
};
use culprit_read::cancellation::CollectionCancellation;
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
    sync::Arc,
};

const MARKER: &str = "private-storage-directory-canary";

fn outbox(path: &Path, command: &str, format: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_culprit"))
        .args(["collect", "outbox", command])
        .arg(path)
        .args(["--format", format])
        .env("CULPRIT_LANG", "en")
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

fn failed_stderr(output: Output) -> String {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn an_existing_outbox_path_reports_the_other_os_code_and_keeps_its_sentence_and_path_on_the_terminal() {
    let home = home("storage-os-code");
    let path = home.0.join(MARKER);
    fs::create_dir(&path).unwrap();
    let cause = fs::create_dir(&path).unwrap_err();
    assert_eq!(cause.kind(), std::io::ErrorKind::AlreadyExists);
    let code = cause.raw_os_error().unwrap();
    let sentence = cause.to_string();
    let stderr = failed_stderr(outbox(&path, "init", "text"));
    assert!(stderr.contains("Failure class: io.other"), "{stderr}");
    assert!(stderr.lines().any(|line| line == format!("OS error {code}")), "{stderr}");
    assert!(stderr.contains(&format!("System detail for {}: {sentence}", path.display())), "{stderr}");

    let json = failed_stderr(outbox(&path, "init", "json"));
    let body: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(body["error"]["class"], json!({"io": {"kind": "other", "code": {"os": code}}}));
    assert!(!json.contains(MARKER));
    assert!(!json.contains(&sentence));
}

#[test]
fn an_outbox_sqlite_read_failure_reports_its_extended_code_and_keeps_its_sentence_on_the_terminal() {
    // SQLite's stable result number for a file that cannot be read as a database.
    const SQLITE_NOTADB: i32 = 26;
    let home = home("storage-sqlite-code");
    let path = home.0.join(MARKER);
    let setup = outbox(&path, "init", "json");
    assert!(setup.status.success(), "{setup:?}");
    fs::write(path.join("journal.sqlite3"), [0xff; 4096]).unwrap();

    let stderr = failed_stderr(outbox(&path, "status", "text"));
    assert!(stderr.contains("Failure class: io.corrupt"), "{stderr}");
    assert!(stderr.lines().any(|line| line == format!("SQLite error {SQLITE_NOTADB}")), "{stderr}");
    assert!(stderr.contains("System detail: file is not a database"), "{stderr}");
    assert!(!stderr.contains(MARKER));

    let json = failed_stderr(outbox(&path, "status", "json"));
    let body: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(body["error"]["class"], json!({"io": {"kind": "corrupt", "code": {"sqlite": SQLITE_NOTADB}}}));
    assert!(!json.contains(MARKER));
    assert!(!json.contains("file is not a database"));
}

struct TestSigningCredential;

impl CredentialResolver for TestSigningCredential {
    fn bearer(&self, _: &str) -> Result<Arc<dyn BearerTokenProvider>> {
        unreachable!("webhook uses a signing password")
    }

    fn database(&self, _: &str) -> Result<Arc<dyn DatabaseTokenProvider>> {
        unreachable!("webhook uses a signing password")
    }

    fn validate_password(&self, profile: &str) -> Result<()> {
        assert_eq!(profile, "signing");
        Ok(())
    }

    fn password(&self, profile: &str) -> Result<PasswordCredential> {
        self.validate_password(profile)?;
        Ok(PasswordCredential { username: "test".into(), password: Secret::new("fixture-signing-key".into()) })
    }
}

#[tokio::test]
async fn notification_failure_keeps_the_storage_path_out_of_the_webhook_and_its_retry_record() {
    let home = home("storage-notification");
    let path = home.0.join(MARKER);
    fs::create_dir(&path).unwrap();
    let cause = fs::create_dir(&path).unwrap_err();
    let error = Outbox::create(&path, OutboxLimits::default()).err().unwrap();
    assert!(local_operation_error_detail(&error).unwrap().contains(MARKER));

    let stamp = "2026-11-25T12:00:00Z";
    let input: AlertBatchInput = serde_json::from_value(json!({
        "evaluated_at": stamp,
        "availability": [{
            "resource_id": "shop", "connection_alias": "shop", "state": "collector-failing",
            "observed_at": stamp, "input_read_complete": true
        }]
    }))
    .unwrap();
    let route: NotificationRoute = serde_json::from_value(json!({
        "name": "ops", "sink": "webhook", "categories": ["evidence-availability"],
        "settings": {"origin": "https://hooks.example.invalid", "signing_credential": "signing"}
    }))
    .unwrap();
    let mut state = DeduplicationState::default();
    let events = AlertEvaluator::new(Default::default()).unwrap().evaluate(&input, &mut state).unwrap();
    let notifier = culprit_workspace::notify::builtin_notifier();
    notifier.enqueue_events(&events, std::slice::from_ref(&route), stamp, &mut state).unwrap();
    let transport = RecordedTransport::with_replies([Err(error)]);
    let batch = notifier
        .dispatch_pending(&mut state, &[route], &TestSigningCredential, &transport, &CollectionCancellation::default())
        .await;
    assert_eq!(batch.failures.len(), 1);
    assert!(local_operation_error_detail(&batch.failures[0].1).unwrap().contains(MARKER));
    let calls = transport.calls();
    assert_eq!(calls.len(), 1);
    let payload = calls[0].body.as_ref().unwrap().expose_secret();
    let notification: Value = serde_json::from_slice(payload).unwrap();
    assert_eq!(notification["schema"], "culprit.alert.v1");
    let journal = DurableFileDeduplicationStore::open(&home.0).unwrap();
    journal.save(&state).unwrap();
    let retry: Value = serde_json::from_slice(&fs::read(home.0.join("notify-dedup.json")).unwrap()).unwrap();
    assert_eq!(retry["state"]["pending_deliveries"].as_array().unwrap().len(), 1);
    for shared in [notification.to_string(), retry.to_string()] {
        assert!(!shared.contains(MARKER));
        assert!(!shared.contains(&cause.to_string()));
    }
}
