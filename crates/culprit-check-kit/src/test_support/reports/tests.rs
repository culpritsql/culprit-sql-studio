//! What counts as a try with less evidence.
use super::{super::ScanFixture, Run, SharedCheck, checks_without_a_scan, findings_prepared};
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
