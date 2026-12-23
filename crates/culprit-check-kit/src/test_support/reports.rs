//! Run one check on a fixture, and find the checks of a package that no fixture makes report.

use std::{collections::BTreeSet, fs, path::Path};

use culprit_model::{Error, Severity, finding::Finding};

use super::{
    FixtureScan,
    measurements::{MAY_SHOW_AS_LOW, SETTING},
};
use crate::Check;

/// What a check says about a scan that production would admit. It also gets the same scan without each thing that was
/// measured, and may not say more about that one: a rule that reads a missing value as zero fails here.
#[track_caller]
pub fn findings(fixture: &FixtureScan, check: &dyn Check) -> Vec<Finding> {
    findings_prepared(fixture, |fixture| run(fixture, check))
}

/// [`findings`] of a check that is bound to one scan's rows: `prepare` binds it again to each lesser scan.
#[track_caller]
pub fn findings_prepared(fixture: &FixtureScan, prepare: impl Fn(&FixtureScan) -> Run) -> Vec<Finding> {
    let full = prepare(fixture);
    assert!(full.refused.is_none(), "{:?}", full.refused);
    fixture.roster().admit_value(&full.found).unwrap();
    let mut problems = Vec::new();
    let mut ran = false;
    for (lost, less) in fixture.without_each_measurement() {
        let less = prepare(&less);
        ran |= less.refused.is_none();
        problems.extend(unfounded(&full, &less, &lost).map(|problem| format!("{problem} without {lost}")));
    }
    assert!(ran, "a check that is bound to one scan's rows is run by `findings_prepared`");
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    full.found
}

/// One run of a check.
pub struct Run {
    found: Vec<Finding>,
    /// Finding nothing would mean that nothing is wrong.
    looked: bool,
    refused: Option<Error>,
}

pub fn run(fixture: &FixtureScan, check: &dyn Check) -> Run {
    let (scan, declaration) = (fixture.scan(), check.declaration());
    assert!(scan.runs(declaration), "{} is not for this engine", declaration.id);
    match check.run(&scan) {
        Ok(found) => Run { found, looked: declaration.can_assess_absence(&scan), refused: None },
        Err(refused) => Run { found: Vec::new(), looked: false, refused: Some(refused) },
    }
}

/// What a check says with less evidence that it didn't say with more. A finding that needed the evidence may leave its
/// place to one that is no worse.
fn unfounded(more: &Run, less: &Run, lost: &str) -> impl Iterator<Item = String> {
    let find = |run: &Run, finding: &Finding| run.found.iter().find(|other| other.id == finding.id).cloned();
    let left = more.found.iter().filter(|before| find(less, before).is_none()).map(|before| before.severity).max();
    let may_show = (MAY_SHOW_AS_LOW.contains(&lost) || lost.starts_with(SETTING)).then_some(Severity::Low);
    let said_more = less.found.iter().filter_map(move |now| match find(more, now) {
        Some(before) if now.severity > before.severity => {
            Some(format!("{} goes from {:?} to {:?}", now.id, before.severity, now.severity))
        }
        None if Some(now.severity) > left.max(may_show) => Some(format!("{} appears, {:?}", now.id, now.severity)),
        _ => None,
    });
    let gone = more.found.iter().filter(move |before| less.looked && find(less, before).is_none());
    said_more.chain(gone.map(|before| format!("{} counts as fixed", before.id)))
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

/// A declaration parses its ID and expects it to be valid. The ID is written there or in a constant beside it. Each
/// engine judges its own settings under the one ID that Check Kit declares for them.
fn declared(source: &str) -> impl Iterator<Item = &str> {
    let settings = source.contains("culprit_check_kit::settings::CONFIGURATION").then_some("config");
    let calls = source.split("CheckId::parse(").skip(1).filter_map(|call| call.split_once(')'));
    let expected = calls.filter(|(_, then)| then.starts_with(".expect("));
    let own = expected.map(move |(id, _)| match id.strip_prefix('"') {
        Some(id) => id.strip_suffix('"').expect("a literal ID"),
        None => {
            let constant = source.split_once("const ID: &str = \"").expect("an ID is a literal or `const ID`").1;
            constant.split('"').next().unwrap()
        }
    });
    own.chain(settings)
}

fn reported(source: &str) -> impl Iterator<Item = &str> {
    let calls = source.split("assert_reports(").skip(1);
    calls.filter_map(|finding| finding.trim_start().strip_prefix('"')?.split(':').next())
}
