//! The check registry stays whole as checks are added: every check written under `src/checks/` is listed in its area's
//! `CHECKS` (and so run by `all()`), once, with an id of its own, and decides before it words.

use std::collections::BTreeSet;
use std::path::Path;

fn check_name(line: &str) -> Option<&str> {
    let (name, signature) = line.strip_prefix("pub fn ")?.split_once('(')?;
    if !matches!(signature, ") -> CheckInfo {" | "engines: crate::CheckEngines<'_>) -> CheckInfo {") {
        return None;
    }
    name.strip_suffix("_info")
}

fn written_checks(dir: &Path, out: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("checks directory") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            written_checks(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let text = std::fs::read_to_string(&path).expect("source");
            for line in text.lines() {
                if let Some(name) = check_name(line) {
                    out.push(name.to_string());
                }
            }
        }
    }
}

#[test]
fn every_check_written_is_registered_once() {
    let mut written = Vec::new();
    written_checks(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../culprit-core/src/analysis/checks"), &mut written);
    let checks = culprit_core::analysis::all();
    assert_eq!(
        checks.len(),
        written.len(),
        "a check under src/checks isn't in its area's CHECKS list (or is listed twice): written {written:?}"
    );
    let roster = culprit_portable_roster::builtin_roster();
    let engines = culprit_core::CheckEngines::Admitted(&roster);
    let ids = checks.iter().map(|check| check.info_in(engines).id).collect::<BTreeSet<_>>();
    assert_eq!(ids.len(), checks.len(), "two checks share an id");
    for c in &checks {
        let info = {
            let roster = culprit_portable_roster::builtin_roster();
            c.info_in(culprit_core::CheckEngines::Admitted(&roster))
        };
        assert!(!info.engines.is_empty(), "{} applies to no engine", info.id);
        assert!(!info.description.is_empty() && !info.title.is_empty(), "{} has no title or description", info.id);
    }
}

/// Every `.rs` file under `dir`, with its text.
fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).expect("checks directory") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push((path.display().to_string(), std::fs::read_to_string(&path).expect("source")));
        }
    }
}

// A built-in check is a `culprit_core::Diagnosis` (decide the cases, then word each one from the catalogs), declared
// with `check!`, whose only form is that; an `impl Check` written by hand would skip the split. Plugins outside this
// crate may still implement `Check` directly.
#[test]
fn every_built_in_check_decides_before_it_words() {
    let mut files = Vec::new();
    sources(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../culprit-core/src/analysis/checks"), &mut files);
    for (path, text) in &files {
        for line in text.lines().map(str::trim_start) {
            assert!(
                !(line.starts_with("impl Check for") || line.starts_with("impl crate::Check for")),
                "{path} implements Check by hand: declare it with check!(.., decide = .., render = .., case<'s> = ..)"
            );
        }
        if text.lines().any(|line| check_name(line).is_some()) {
            assert!(text.contains("decide = "), "{path} declares a check that doesn't decide before it words");
        }
    }
}
