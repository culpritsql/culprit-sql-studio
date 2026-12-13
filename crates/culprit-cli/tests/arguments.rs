//! Exercise Clap's process-level diagnostics, including its generated suggestions and help.
use super::workspace::{cli, home};

const PRIVATE: &str = "private_argument_95f42";

#[test]
fn rejected_arguments_hide_input_and_keep_the_command_syntax_and_catalog_guidance() {
    let h = home("private-arguments");
    let unknown = format!("--{PRIVATE}");
    let cases: &[(&[&str], &[&str])] = &[
        (&[PRIVATE], &["<COMMAND>"]),
        (&["run", "x", &unknown], &["--sql", "<CONNECTION>"]),
        (&["--format", PRIVATE, "scan", "x"], &["--format", "sarif"]),
        (&["top", PRIVATE, "-n", PRIVATE], &["--limit"]),
        (&["scan", PRIVATE, "--window"], &["--window"]),
        (&["scan", PRIVATE, "--window", PRIVATE], &["--window", "90m"]),
        (&["scan", PRIVATE, "--window-days", PRIVATE], &["--window-days", "90m"]),
        (&["changes", PRIVATE, "--recent", PRIVATE], &["--recent", "24h"]),
        (&["explain", PRIVATE, "--file", PRIVATE, "--sql", PRIVATE], &["--file", "--sql"]),
    ];
    for &(args, expected) in cases {
        let out = cli(&h).args(args).env("CULPRIT_LANG", PRIVATE).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty());
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(!err.contains(PRIVATE), "{args:?}: {err}");
        for &word in expected {
            assert!(err.contains(word), "{args:?}: {err}");
        }
    }
}

#[test]
fn finding_gates_document_the_same_exit_code_as_verification() {
    let h = home("finding-exits");
    for command in ["scan", "lint-sql", "verify"] {
        let out = cli(&h).args(["--lang", "en", command, "--help"]).output().unwrap();
        assert!(out.status.success(), "{command}");
        let text = String::from_utf8(out.stdout).unwrap().split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(text.contains("Exit with code 3"), "{command} help: {text}");
    }
}

#[test]
fn public_help_and_version_do_not_echo_environment_values() {
    let h = home("private-help");
    for (flag, expected) in [("--help", "--lang"), ("--version", env!("CARGO_PKG_VERSION"))] {
        let out = cli(&h).arg(flag).env("CULPRIT_LANG", PRIVATE).output().unwrap();
        assert!(out.status.success());
        assert!(out.stderr.is_empty());
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains(expected) && !text.contains(PRIVATE), "{text}");
    }
}

#[test]
fn language_fallback_and_lookback_validation_hide_the_original_text() {
    let h = home("private-inputs");
    let out =
        cli(&h).args(["--format", "text", "--lang", PRIVATE, "deadlocks", "x", "--since", PRIVATE]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(!err.contains(PRIVATE), "{err}");
    assert!(err.contains("90m") && err.contains("en"), "{err}");
}
