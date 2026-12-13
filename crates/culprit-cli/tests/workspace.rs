#[path = "../../../dev/test_workspace.rs"]
mod isolation;

pub(crate) use isolation::{Home, home};

#[allow(clippy::disallowed_types, reason = "test fixture spawns a child process")]
pub(crate) fn cli(home: &Home) -> std::process::Command {
    home.command(env!("CARGO_BIN_EXE_culprit"))
}

#[test]
fn fixtures_with_the_same_tag_own_distinct_directories() {
    let first = home("identical-test-tag");
    let sentinel = first.0.join("sentinel");
    std::fs::write(&sentinel, b"belongs to the first fixture").unwrap();
    let second = home("identical-test-tag");
    assert_ne!(first.0, second.0);
    let second_path = second.0.clone();
    drop(second);
    assert!(!second_path.exists());
    assert_eq!(std::fs::read(sentinel).unwrap(), b"belongs to the first fixture");
}

#[tokio::test]
async fn admission_acknowledgement_reports_one_observation_with_another_still_pending() {
    use culprit_admission::{
        RecoveryLabel, RecoveryTransport, SavedAdmissionTarget, SourceAdmission, SourceAdmissionScope,
        SourceAdmissionStart,
    };
    use culprit_workspace::{NewConnection, Workspace, store::Store};
    use std::sync::Arc;

    let home = home("admission-summary");
    let ws = Workspace::open_in(home.0.clone(), Arc::new(culprit_portable_roster::builtin_roster()));
    let journal = home.0.join("source-admission");
    let first = "a".repeat(32);
    let second = "b".repeat(32);
    for (name, id) in [("customers", &first), ("orders", &second)] {
        ws.connections()
            .add(NewConnection {
                name: name.into(),
                input: format!("postgres://reader@original.fixture.invalid:5432/{name}").into(),
                auth: Some(culprit_model::AuthKind::NONE),
                ..Default::default()
            })
            .unwrap();
        let saved_id = ws.connections().id(name).unwrap();
        let route = ws.current_scan_recovery_route(&saved_id).unwrap().unwrap();
        let target = SavedAdmissionTarget {
            route,
            engine: culprit_portable_roster::engine_ids::POSTGRES,
            host: RecoveryLabel::from_configured("original.fixture.invalid"),
            port: Some(5432),
            database: RecoveryLabel::from_configured(name),
            transport: if name == "orders" {
                RecoveryTransport::Ssh {
                    draft: true,
                    jump: RecoveryLabel::Named { label: "draft-jump.fixture.invalid".into() },
                    port: Some(2222),
                }
            } else {
                RecoveryTransport::Direct { draft: false }
            },
        };
        let owner = SourceAdmission::acquire(journal.clone(), SourceAdmissionScope::saved(&saved_id)).await.unwrap();
        let test = (name == "orders").then_some(culprit_protocol::ConnectionTestKind::Ssh);
        owner.started(id.clone(), SourceAdmissionStart::Saved { target, test }).await.unwrap();
    }
    let saved_id = ws.connections().id("orders").unwrap();
    Store::new(ws.paths())
        .update("orders", |row| {
            row.host = "replacement.fixture.invalid".into();
            row.database = Some("different".into());
        })
        .unwrap();
    assert_eq!(ws.connections().id("orders").unwrap(), saved_id);
    let fenced = cli(&home).args(["scan", "orders", "--json"]).output().unwrap();
    assert!(!fenced.status.success());
    let error = serde_json::from_slice::<serde_json::Value>(&fenced.stderr).unwrap();
    assert_eq!(error["error"]["detail"]["collection-stopped"], "cancellation-unconfirmed");

    let status = || {
        let output = cli(&home).args(["collect", "admission", "status", "--json"]).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let pending = status();
    let pending = pending["pending"].as_array().unwrap();
    assert_eq!(pending.len(), 2);
    let retargeted = pending.iter().find(|row| row["status"]["observation_id"] == second).unwrap();
    assert_eq!(retargeted["original_target"]["host"]["label"], "original.fixture.invalid");
    assert_eq!(retargeted["original_target"]["database"]["label"], "orders");
    assert_eq!(retargeted["original_target"]["transport"]["jump"]["label"], "draft-jump.fixture.invalid");
    assert_eq!(
        retargeted["current_target"],
        serde_json::json!({"kind":"known","name":"orders","matches_original":false})
    );
    let status_text =
        || cli(&home).args(["--format", "text", "--lang", "en", "collect", "admission", "status"]).output().unwrap();
    let text = status_text();
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("original.fixture.invalid"));
    assert!(text.contains("draft-jump.fixture.invalid"));
    assert!(text.contains(&culprit_model::t!("collection.admission.ssh_draft")), "{text}");
    assert!(!text.contains("replacement.fixture.invalid"));
    assert!(text.contains(&culprit_model::t!("collection.admission.route_changed")), "{text}");

    std::fs::write(ws.paths().connections_file(), "[PRIVATE-FIXTURE-DECLARATION").unwrap();
    let blocked = status();
    let blocked = blocked["pending"].as_array().unwrap();
    assert_eq!(blocked.len(), 2);
    assert!(blocked.iter().all(|row| row["current_target"] == serde_json::json!({"kind":"unknown"})));
    let retargeted = blocked.iter().find(|row| row["status"]["observation_id"] == second).unwrap();
    assert_eq!(retargeted["original_target"]["host"]["label"], "original.fixture.invalid");
    let text = status_text();
    assert!(text.status.success());
    assert!(text.stderr.is_empty());
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("original.fixture.invalid"));
    assert!(text.contains(&second));
    assert!(text.contains(&culprit_model::t!("collection.admission.current_unknown")), "{text}");
    assert!(!text.contains("PRIVATE-FIXTURE-DECLARATION"));
    let acknowledged = cli(&home)
        .args(["--format", "text", "--lang", "en"])
        .args(["collect", "admission", "acknowledge", second.as_str(), "--source-quiescent"])
        .output()
        .unwrap();
    assert!(acknowledged.status.success(), "{}", String::from_utf8_lossy(&acknowledged.stderr));
    let text = String::from_utf8(acknowledged.stdout).unwrap();
    assert!(text.contains(&second));
    assert!(!text.contains(&culprit_model::t!("collection.admission.quiet")), "{text}");
    let remaining = status();
    assert_eq!(remaining["pending"].as_array().unwrap().len(), 1);
    assert_eq!(remaining["pending"][0]["status"]["observation_id"], first);

    let output = cli(&home)
        .args(["collect", "admission", "acknowledge", first.as_str(), "--source-quiescent", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::json!({ "observation_id": first, "acknowledged": true })
    );
    assert!(status()["pending"].as_array().unwrap().is_empty());
}
