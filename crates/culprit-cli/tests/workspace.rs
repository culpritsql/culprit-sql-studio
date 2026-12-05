#[path = "../../../dev/test_workspace.rs"]
mod isolation;

pub(crate) use isolation::{Home, home};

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
    use culprit_admission::{SavedAdmissionTarget, SourceAdmission, SourceAdmissionScope, SourceAdmissionStart};
    use culprit_workspace::{NewConnection, Workspace, store::Store};
    use std::sync::Arc;

    let home = home("admission-summary");
    let ws = Workspace::open_in(home.0.clone(), Arc::new(culprit_portable_roster::builtin_roster()));
    let journal = home.0.join("source-admission");
    let first = "a".repeat(32);
    let second = "b".repeat(32);
    for (name, id) in [("customers", &first), ("orders", &second)] {
        ws.add_connection(NewConnection {
            name: name.into(),
            input: format!("postgres://reader@original.fixture.invalid:5432/{name}").into(),
            auth: Some(culprit_core::AuthKind::None),
            ..Default::default()
        })
        .unwrap();
        let saved_id = ws.connection_id(name).unwrap();
        let route = ws.current_scan_recovery_route(&saved_id).unwrap().unwrap();
        let target = SavedAdmissionTarget {
            route,
            engine: culprit_core::engine_ids::POSTGRES,
            host: Some("original.fixture.invalid".into()),
            port: Some(5432),
            database: Some(name.into()),
        };
        let owner = SourceAdmission::acquire(journal.clone(), SourceAdmissionScope::saved(&saved_id)).await.unwrap();
        owner.started(id.clone(), SourceAdmissionStart::Saved { target, test: None }).await.unwrap();
    }
    let saved_id = ws.connection_id("orders").unwrap();
    Store::new(ws.paths())
        .update("orders", |row| {
            row.host = "replacement.fixture.invalid".into();
            row.database = Some("different".into());
        })
        .unwrap();
    assert_eq!(ws.connection_id("orders").unwrap(), saved_id);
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
    assert_eq!(retargeted["original_target"]["host"], "original.fixture.invalid");
    assert_eq!(retargeted["original_target"]["database"], "orders");
    assert_eq!(retargeted["current_name"], "orders");
    assert_eq!(retargeted["original_route_current"], false);
    let text = cli(&home)
        .args(["--format", "text", "--lang", "en"])
        .args(["collect", "admission", "status"])
        .output()
        .unwrap();
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("original.fixture.invalid"));
    assert!(!text.contains("replacement.fixture.invalid"));
    assert!(text.contains("The original saved route is no longer current."), "{text}");
    let acknowledged = cli(&home)
        .args(["--format", "text", "--lang", "en"])
        .args(["collect", "admission", "acknowledge", second.as_str(), "--source-quiescent"])
        .output()
        .unwrap();
    assert!(acknowledged.status.success(), "{}", String::from_utf8_lossy(&acknowledged.stderr));
    let text = String::from_utf8(acknowledged.stdout).unwrap();
    assert!(text.contains(&second));
    assert!(!text.contains("No unresolved database work is recorded for this workspace."), "{text}");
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
