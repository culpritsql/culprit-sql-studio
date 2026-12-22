//! Run one check on a fixture, and find the checks of a package that no fixture makes report.

use std::{collections::BTreeSet, fs, path::Path};

use culprit_model::{Severity, finding::Finding};

use super::FixtureScan;
use crate::Check;

/// What a check says about a scan that production would admit.
pub fn findings(fixture: &FixtureScan, check: &dyn Check) -> Vec<Finding> {
    assert!(check.declaration().applies(fixture.engine()), "{} is not for this engine", check.declaration().id);
    let found = check.run(&fixture.scan()).unwrap();
    fixture.roster().admit_value(&found).unwrap();
    found
}

/// The check reports this one finding and nothing else. [`checks_without_a_scan`] looks for these calls.
#[track_caller]
pub fn assert_reports(finding: &str, severity: Severity, found: Vec<Finding>) {
    let found: Vec<_> = found.iter().map(|finding| (finding.id.as_str(), finding.severity)).collect();
    assert_eq!(found, [(finding, severity)]);
}

/// How bad the one thing a check found is, or that it found nothing.
#[track_caller]
pub fn severity(found: Vec<Finding>) -> Option<Severity> {
    assert!(found.len() <= 1, "{} findings", found.len());
    found.first().map(|finding| finding.severity)
}

/// The checks a package declares and never passes to [`assert_reports`]. Reading the sources also finds a check that was
/// written but never registered.
pub fn checks_without_a_scan(package: &str) -> Vec<String> {
    let sources = sources(&Path::new(package).join("src"));
    let reported: BTreeSet<_> = sources.iter().flat_map(|source| reported(source)).collect();
    let declared: BTreeSet<_> = sources.iter().flat_map(|source| declared(source)).collect();
    assert!(!declared.is_empty(), "no check is declared in {package}");
    declared.difference(&reported).map(|check| check.to_string()).collect()
}

fn sources(directory: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(sources(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(fs::read_to_string(path).unwrap());
        }
    }
    found
}

/// A declaration parses its ID and expects it to be valid. The ID is written there or in a constant beside it.
fn declared(source: &str) -> impl Iterator<Item = &str> {
    let calls = source.split("CheckId::parse(").skip(1).filter_map(|call| call.split_once(").expect("));
    calls.map(move |(id, _)| match id.strip_prefix('"') {
        Some(id) => id.strip_suffix('"').expect("a literal ID"),
        None => {
            let constant = source.split_once("const ID: &str = \"").expect("an ID is a literal or `const ID`").1;
            constant.split('"').next().unwrap()
        }
    })
}

fn reported(source: &str) -> impl Iterator<Item = &str> {
    let calls = source.split("assert_reports(").skip(1);
    calls.filter_map(|finding| finding.trim_start().strip_prefix('"')?.split(':').next())
}
