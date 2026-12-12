//! Count both built-in registration paths. An area declares a check through the macro,
//! or an engine binds a portable diagnosis through a declared scan check.

use std::collections::BTreeSet;
use std::path::Path;

fn check_name(line: &str) -> Option<&str> {
    let (name, signature) = line.strip_prefix("pub fn ")?.split_once('(')?;
    if !matches!(signature, ") -> CheckInfo {" | "engines: crate::CheckEngines<'_>) -> CheckInfo {") {
        return None;
    }
    name.strip_suffix("_info")
}

fn declared_check_name(line: &str) -> Option<&str> {
    line.strip_prefix("pub(crate) static ")?.strip_suffix(": DeclaredScanCheck = DeclaredScanCheck {")
}

fn core_sources() -> Vec<(String, String)> {
    let core = Path::new(env!("CARGO_MANIFEST_DIR")).join("../culprit-core/src");
    let mut files = Vec::new();
    for dir in ["analysis/checks", "engines"] {
        sources(&core.join(dir), &mut files);
    }
    files
}

#[test]
fn every_check_written_is_registered_once() {
    let files = core_sources();
    let written: Vec<_> = files
        .iter()
        .flat_map(|(_, text)| text.lines())
        .filter_map(|line| check_name(line).or_else(|| declared_check_name(line)))
        .collect();
    let checks = culprit_core::analysis::all();
    assert_eq!(
        checks.len(),
        written.len(),
        "a check is missing from the registry or listed twice: written {written:?}"
    );
    let roster = culprit_portable_roster::builtin_roster();
    let engines = culprit_core::CheckEngines::Admitted(&roster);
    let ids = checks.iter().map(|check| check.info_in(engines).id).collect::<BTreeSet<_>>();
    assert_eq!(ids.len(), checks.len(), "two checks share an id");
    for c in &checks {
        let info = c.info_in(engines);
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

// Built-ins declare a diagnosis or a Kit slot. A hand-written Core Check would bypass the split.
#[test]
fn every_built_in_check_decides_before_it_words() {
    for (path, text) in core_sources() {
        for line in text.lines().map(str::trim_start) {
            assert!(
                !(line.starts_with("impl Check for")
                    || line.starts_with("impl crate::Check for")
                    || line.starts_with("impl KitCheck for")
                    || (line.starts_with("impl crate::analysis::checks::KitCheck for")
                        && !line.ends_with("for $ty {"))),
                "{path} implements Check by hand: declare it with check!(.., decide = .., render = .., case<'s> = ..)"
            );
        }
        if text.lines().any(|line| check_name(line).is_some()) {
            assert!(
                text.contains("decide = ") || text.contains("kit = "),
                "{path} declares a check without a diagnosis or a Kit slot"
            );
        }
    }
}
