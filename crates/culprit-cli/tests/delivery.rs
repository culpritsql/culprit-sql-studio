//! Exercise the real process output path, including the standard library's bad-descriptor handling.
use super::workspace::{cli, home};
use std::fs::{self, File};

#[test]
fn redirected_digest_requires_a_writable_output_handle() {
    let home = home("redirected-digest");
    let file = home.path().join("report.json");
    let errors = home.path().join("error.json");
    let run = |stdout| {
        cli(&home)
            .args([
                "--json",
                "digest",
                "--report",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.report.json"),
            ])
            .status_with_files(stdout, File::create(&errors).unwrap())
            .unwrap()
    };

    assert!(run(File::create(&file).unwrap()).success());
    let saved = fs::read(&file).unwrap();
    assert!(serde_json::from_slice::<serde_json::Value>(&saved).unwrap().is_object());
    assert_eq!(run(File::open(&file).unwrap()).code(), Some(1));
    assert_eq!(fs::read(&file).unwrap(), saved);
    let error: serde_json::Value = serde_json::from_slice(&fs::read(errors).unwrap()).unwrap();
    assert_eq!(error["error"]["code"], "internal");
    assert_eq!(error["error"]["message"], culprit_model::t!("cli.output_failed"));
}
