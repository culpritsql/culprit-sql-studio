//! What counts as a try with less evidence.
use super::{
    super::ScanFixture, Confidence, Finding, Run, Severity, SharedCheck, checks_without_a_scan, claims_more,
    findings_prepared, unworded_finding,
};
use culprit_model::{SourceState, catalog::Setting, coverage::sources};
use std::cell::Cell;

/// A check that says something only about these scans. The whole one comes first, as number 0.
fn says_something_about(scans: impl Fn(usize) -> bool) {
    let next = Cell::new(0);
    let found = findings_prepared(&ScanFixture::healthy().admit(), |_| {
        let scan = next.replace(next.get() + 1);
        let unrun = (!scans(scan)).then(|| "not for this scan".to_owned());
        Run { found: Vec::new(), unlisted: Vec::new(), looked: unrun.is_none(), unrun }
    });
    assert!(found.is_empty() && next.get() > 2);
}

#[test]
fn a_scan_without_what_a_check_needs_is_left_out() {
    says_something_about(|scan| scan < 2);
}

#[test]
#[should_panic(expected = "the check ran on 0 of")]
fn a_check_that_ran_on_no_scan_with_less_evidence_fails() {
    says_something_about(|scan| scan == 0);
}

#[test]
#[should_panic(expected = "nothing about the whole scan")]
fn a_check_that_is_not_for_the_whole_scan_fails() {
    says_something_about(|scan| scan > 0);
}

/// No report can hold a number that isn't one, so nothing can be taken out of what stands around it.
#[test]
fn a_scan_that_no_report_can_hold_needs_no_try_with_less_evidence() {
    let counted =
        |executions: f64| ScanFixture::healthy().query("1", "SELECT 1", |query| query.executions = executions).admit();
    assert_eq!(counted(0.0).unwritable_sections(), [""; 0]);
    for executions in [f64::NAN, f64::INFINITY] {
        let scan = counted(executions);
        assert_eq!(scan.unwritable_sections(), ["workload"]);
        assert!(!scan.without_each_measurement().iter().any(|(lost, _)| lost.starts_with("workload")));
        findings_prepared(&scan, |_| Run { found: Vec::new(), unlisted: Vec::new(), looked: true, unrun: None });
    }
}

#[test]
fn a_listed_check_that_no_scan_makes_report_is_named() {
    crate::check_list! {
        enum Listed {
            Silent = "silent",
        }
    }
    let silent = checks_without_a_scan(env!("CARGO_MANIFEST_DIR"), Listed::ALL, &[SharedCheck::Config]);
    assert_eq!(silent, ["silent", "config"]);
}

#[test]
fn a_finding_claims_more_when_it_gets_more_severe_or_surer_of_the_same() {
    let finding = |severity, confidence| Finding { severity, confidence, ..unworded_finding() };
    let before = finding(Severity::Medium, Confidence::Medium);
    for (severity, confidence, claims) in [
        (Severity::High, Confidence::Low, true),
        (Severity::Medium, Confidence::High, true),
        (Severity::Medium, Confidence::Medium, false),
        (Severity::Medium, Confidence::Low, false),
        (Severity::Low, Confidence::High, false),
    ] {
        assert_eq!(
            claims_more(&before, &finding(severity, confidence)).is_some(),
            claims,
            "{severity:?} {confidence:?}"
        );
    }
}

/// Without one of them the other would settle what the scan leaves open, and a check would seem to say more with less.
#[test]
fn two_rows_of_one_setting_are_lost_together() {
    let setting = |value: &str, scope: &str| Setting {
        name: "max_connections".into(),
        value: value.into(),
        default_value: None,
        scope: scope.into(),
    };
    let rows = vec![setting("0", "database"), setting("1", "database"), setting("1", "server")];
    let scan = ScanFixture::healthy().with(|fields| fields.settings = rows).admit();
    let left: Vec<Vec<String>> = scan
        .without_each_measurement()
        .iter()
        .filter(|(lost, _)| lost == "the setting max_connections")
        .map(|(_, less)| {
            let fields = less.base().fields();
            assert!(
                !fields
                    .sources
                    .iter()
                    .any(|read| { read.source == sources::SETTINGS && read.state == SourceState::Collected })
            );
            fields.settings.iter().map(|setting| format!("{}={}", setting.scope, setting.value)).collect()
        })
        .collect();
    assert_eq!(left, [vec!["server=1".to_owned()], vec!["database=0".to_owned(), "database=1".to_owned()]]);
}
