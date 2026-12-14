//! Every built-in advertises a single catalog entry and binds its diagnosis through the same check macro.

use std::collections::BTreeSet;
use std::path::Path;

fn check_name(line: &str) -> Option<&str> {
    let declaration = line.strip_prefix("pub ").or_else(|| line.strip_prefix("pub(crate) ")).unwrap_or(line);
    let (name, signature) = declaration.strip_prefix("fn ")?.split_once('(')?;
    if !matches!(signature, ") -> CheckInfo {" | "engines: crate::CheckEngines<'_>) -> CheckInfo {") {
        return None;
    }
    name.strip_suffix("_info")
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
    let written: Vec<_> = files.iter().flat_map(|(_, text)| text.lines()).filter_map(check_name).collect();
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

// A hand-written Core check would bypass the shared evidence and diagnosis path.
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
                "{path} implements Check by hand. Register its diagnosis through check!(.., kit = .., evidence = ..)"
            );
        }
        if text.lines().any(|line| check_name(line).is_some()) {
            assert!(
                text.contains("check!(") && text.contains("kit = "),
                "{path} declares a check without a registered diagnosis"
            );
        }
    }
}
