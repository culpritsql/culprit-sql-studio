//! Every built-in advertises a single catalog entry and binds its diagnosis through the same check macro.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn check_bindings(source: &str) -> impl Iterator<Item = (&str, &str)> {
    source.match_indices("check!(").filter_map(|(offset, marker)| {
        let prefix = source[..offset].rsplit('\n').next()?;
        if !prefix.trim().is_empty() {
            return None;
        }
        let (body, _) = source[offset + marker.len()..].split_once(");").expect("terminated check registration");
        let (name, binding) = body.split_once(':').expect("check type and owner");
        Some((name.trim(), binding.trim()))
    })
}

fn core_sources() -> Vec<(PathBuf, String)> {
    let core = Path::new(env!("CARGO_MANIFEST_DIR")).join("../culprit-core/src");
    let mut files = Vec::new();
    for dir in ["analysis/checks", "engines"] {
        sources(&core.join(dir), &mut files);
    }
    files
}

#[test]
fn every_check_has_its_own_id_an_engine_and_a_text() {
    let checks = culprit_core::analysis::all();
    let roster = culprit_portable_roster::builtin_roster();
    let engines = culprit_model::CheckEngines::Admitted(&roster);
    let ids = checks.iter().map(|check| check.info_in(engines).id).collect::<BTreeSet<_>>();
    assert_eq!(ids.len(), checks.len(), "two checks share an id");
    for c in &checks {
        let info = c.info_in(engines);
        assert!(!info.engines.is_empty(), "{} applies to no engine", info.id);
        assert!(!info.description.is_empty() && !info.title.is_empty(), "{} has no title or description", info.id);
    }
}

/// Every `.rs` file under `dir`, with its text. A folder of tests can hold the checks of a made-up engine.
fn sources(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
    for entry in std::fs::read_dir(dir).expect("checks directory") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            if !path.ends_with("tests") {
                sources(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            let text = std::fs::read_to_string(&path).expect("source");
            out.push((path, text));
        }
    }
}

/// It runs a listed check and then what the engine of the scan adds to it. It judges nothing itself.
const RUNS_LISTED_CHECKS: (&str, &str) = ("analysis/checks/own.rs", "impl KitCheck for Slot {");

// A hand-written Core check would bypass the shared evidence and diagnosis path.
#[test]
fn every_built_in_check_decides_before_it_words() {
    let (file, adapter) = RUNS_LISTED_CHECKS;
    for (path, text) in core_sources() {
        let runs_listed_checks = path.ends_with(file);
        let source = path.display();
        for line in text.lines().map(str::trim_start).filter(|line| *line != adapter || !runs_listed_checks) {
            assert!(
                !(line.starts_with("impl Check for")
                    || line.starts_with("impl crate::Check for")
                    || line.starts_with("impl KitCheck for")
                    || (line.starts_with("impl crate::analysis::checks::KitCheck for")
                        && !line.ends_with("for $ty {"))),
                "{source} implements Check by hand. Register its diagnosis through check!(.., kit = ..)"
            );
        }
        for (name, binding) in check_bindings(&text) {
            let (declaration, diagnosis) = binding.split_once(',').expect("a check needs an owner and diagnosis");
            assert!(
                !declaration.trim().is_empty() && diagnosis.trim_start().starts_with("kit = "),
                "{source} declares {name} without a shared owner declaration and diagnosis"
            );
        }
    }
}
