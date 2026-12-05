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
    use culprit_admission::{SourceAdmission, SourceAdmissionScope};
    use culprit_core::telemetry::SourceAdmissionRoute;

    let home = home("admission-summary");
    let journal = home.0.join("source-admission");
    let first = "a".repeat(32);
    let second = "b".repeat(32);
    for (name, id) in [("customers", &first), ("orders", &second)] {
        let owner = SourceAdmission::acquire(journal.clone(), SourceAdmissionScope::saved(name)).await.unwrap();
        owner.started(id.clone(), SourceAdmissionRoute::SavedConnection { name: name.into() }).await.unwrap();
    }

    let status = || {
        let output = cli(&home).args(["collect", "admission", "status", "--json"]).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    assert_eq!(status()["pending"].as_array().unwrap().len(), 2);
    let acknowledged = cli(&home)
        .args(["collect", "admission", "acknowledge", second.as_str(), "--source-quiescent"])
        .output()
        .unwrap();
    assert!(acknowledged.status.success(), "{}", String::from_utf8_lossy(&acknowledged.stderr));
    let text = String::from_utf8(acknowledged.stdout).unwrap();
    assert!(text.contains(&second));
    assert!(!text.contains(&culprit_core::t!("collection.admission.quiet")));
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
