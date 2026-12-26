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
        // A time span is no secret, and somebody who mistyped it wants to see it.
        (&["scan", PRIVATE, "--window", "soon"], &["--window", "90m", "\"soon\""]),
        (&["scan", PRIVATE, "--window-days", "soon"], &["--window-days", "6h", "\"soon\""]),
        (&["changes", PRIVATE, "--recent", "soon"], &["--recent", "24h", "`soon`"]),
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
fn an_unknown_language_and_a_mistyped_time_span_are_shown_as_typed() {
    let h = home("typed-inputs");
    let out = cli(&h).args(["--format", "text", "--lang", "xx", "deadlocks", "x", "--since", "soon"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("no language xx (known: en,"), "{err}");
    assert!(err.contains("Can't read `soon` as a time span") && err.contains("90m"), "{err}");
}
