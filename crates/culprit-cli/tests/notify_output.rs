use super::workspace::home;
use serde_json::{Value, json};
use std::{fs, process::Command};

#[test]
fn discard_uses_human_stderr_and_preserves_the_json_report_and_error_streams() {
    let home = home("notify-output");
    let root = &home.0;
    let config = root.join("config.json");
    let batch = root.join("input.json");
    let path = root.join("notify-dedup.json");
    let old = br#"{"format":"culprit.notify.v3","state":{"episodes":{},"findings":{},"regressions":{},"availability":{},"pending_deliveries":[]}}"#;
    let settings = json!({"state":root, "credentials":{"signing":{"kind":"password-environment","username":"bot","variable":"CULPRIT_NOTIFY_OUTPUT_TEST_SECRET"}},
        "routes":[{"name":"ops","sink":"webhook","categories":["regression"],
        "settings":{"origin":"https://hooks.example.com","signing_credential":"signing"}}]});
    fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    fs::write(&batch, br#"{"evaluated_at":"2026-11-25T12:00:00Z"}"#).unwrap();

    let run = |format: &str, dry: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_culprit"));
        command
            .args(["collect", "notify", "evaluate", "--format", format, "--config"])
            .arg(&config)
            .arg("--input")
            .arg(&batch)
            .env("CULPRIT_HOME", root)
            .env("NO_COLOR", "1")
            .env("CULPRIT_LANG", "en")
            .env_remove("CULPRIT_NOTIFY_OUTPUT_TEST_SECRET");
        if dry {
            command.arg("--dry-run");
        }
        command.output().unwrap()
    };

    let notice = culprit_core::t!("notify.store.discarded");
    for format in ["text", "json"] {
        fs::write(&path, old).unwrap();
        for (dry, first_real) in [(true, false), (false, true), (false, false)] {
            let output = run(format, dry);
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(output.status.success(), "{stderr}");
            if format == "json" {
                assert!(stderr.is_empty(), "{stderr}");
                let report: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(report["warning"].as_str(), first_real.then_some(notice.as_str()));
            } else {
                assert_eq!(stderr.trim_end(), if first_real { &notice } else { "" });
                assert!(!String::from_utf8(output.stdout).unwrap().contains(&notice));
            }
            if dry {
                assert_eq!(fs::read(&path).unwrap(), old);
            }
        }
    }
    let stamp = "2026-11-25T12:00:00Z";
    let input = json!({"evaluated_at":stamp,"regressions":[{"resource_id":"shop","regression_id":"slow",
        "connection_alias":"shop","observed_until":stamp,"title":"","summary":""}]});
    fs::write(&batch, serde_json::to_vec(&input).unwrap()).unwrap();
    for format in ["text", "json"] {
        fs::write(&path, old).unwrap();
        let failure = run(format, false);
        assert!(!failure.status.success());
        assert!(failure.stdout.is_empty());
        let stderr = String::from_utf8(failure.stderr).unwrap();
        if format == "json" {
            let body: Value = serde_json::from_str(&stderr).unwrap();
            assert!(body["error"]["hint"].as_str().unwrap().lines().any(|line| line == notice));
        } else {
            let (early, error) = stderr.split_once('\n').unwrap();
            assert_eq!(early, notice);
            assert!(!error.contains(&notice));
        }
    }

    let input = json!({"evaluated_at":stamp,"availability":[{"resource_id":"shop","state":"observed",
        "connection_alias":"x".repeat(8*1024*1024), "observed_at":stamp, "input_read_complete":true, "context_issues":[]}]});
    fs::write(&batch, serde_json::to_vec(&input).unwrap()).unwrap();
    fs::write(&path, old).unwrap();
    for dry in [true, false] {
        let refusal = run("text", dry);
        let stderr = String::from_utf8(refusal.stderr).unwrap();
        assert!(!refusal.status.success());
        assert!(!stderr.contains(&notice));
        assert!(stderr.contains(&culprit_core::t!("notify.store.preserved")));
        assert_eq!(fs::read(&path).unwrap(), old);
    }
}
