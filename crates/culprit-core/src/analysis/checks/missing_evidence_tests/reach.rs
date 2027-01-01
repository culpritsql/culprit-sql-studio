//! No check waits for something that nobody reads.
//!
//! Eight checks couldn't report on some engines: they asked for a number that only another engine's reader gives, and
//! their tests set it by hand.

use std::collections::{BTreeMap, BTreeSet};

use culprit_check_kit::test_support::{is_measured, signals_asked};

use super::{Demo, analyze, given::Given};
use crate::Report;

/// What a scan of these tests holds although no code of its engine puts it there, and why that is right.
const ONLY_IN_SCANS: [(&str, &str, &str); 0] = [];

/// What the tests of an engine's packages put into a scan and none of its readers, and why that is right.
const ONLY_IN_TESTS: [(&str, &str, &str); 4] = [
    ("mysql", "CounterRatioGap.native_instance", "a test shows that a saved counter with an instance is refused"),
    ("mysql", "NativeCounterSet.ratios", "a test shows that a saved thread group with a ratio is refused"),
    ("mysql", "NativeCounterSet.ratio_gaps", "a test shows that a saved thread group with such a gap is refused"),
    ("yugabyte", "DatabaseIdentity.incarnation", "a test shows that a scan that says this is refused"),
];

/// The checks that no scan shows on this engine, and why.
const NOT_SHOWN: [(&str, &str, &str); 0] = [];

fn engine_of(demo: &Demo) -> &str {
    demo.scan["server"]["engine"].as_str().unwrap()
}

/// What was found on an engine, and in which scans.
type Found = BTreeMap<(String, String), BTreeSet<String>>;

/// `found` holds what is listed with a reason, and nothing else.
fn assert_listed(found: &Found, list: &[(&str, &str, &str)], says: &str) {
    let listed: BTreeSet<_> = list.iter().map(|(engine, what, _)| ((*engine).to_owned(), (*what).to_owned())).collect();
    let unlisted: Vec<_> = found.iter().filter(|(what, _)| !listed.contains(*what)).collect();
    let hint = "This reads the source: what it can't follow is listed with that reason";
    assert!(unlisted.is_empty(), "{says}. ({hint}.) {unlisted:#?}");
    let unused: Vec<_> = listed.iter().filter(|what| !found.contains_key(*what)).collect();
    assert!(unused.is_empty(), "listed, and not found any more: {unused:?}");
}

/// The checks that found something, also what was merged into another finding.
fn reporting(report: &Report) -> BTreeSet<String> {
    let merged = report.refinement.iter().map(|decision| decision.finding.as_str());
    let shown = report.findings.iter().map(|finding| finding.id.as_str());
    shown.chain(merged).map(|id| id.split(':').next().unwrap().to_owned()).collect()
}

/// Such a value makes a check report in a test, and never on a server.
#[test]
fn no_scan_holds_what_no_reader_of_its_engine_gives() {
    let given = Given::read();
    let mut invented = Found::new();
    for demo in Demo::all() {
        let engine = engine_of(&demo);
        let mut add = |value: String| {
            invented.entry((engine.to_owned(), value)).or_default().insert(demo.name.clone());
        };
        for (path, pointers) in &demo.places {
            for pointer in pointers {
                let value = demo.scan.pointer(pointer).unwrap();
                if !is_measured(path, value) || value.as_array().is_some_and(Vec::is_empty) {
                    continue;
                }
                let place = given.place(&demo.scan, pointer).filter(|place| given.can_be_missing(place));
                if let Some(place) = place.filter(|place| !given.gives(engine, place)) {
                    add(format!("{}.{}", place.0, place.1));
                }
            }
        }
        let signals = demo.scan.pointer("/pressure/signals").and_then(serde_json::Value::as_array);
        for key in signals.into_iter().flatten().map(|signal| signal["key"].as_str().unwrap()) {
            if !given.names_signal(engine, key) {
                add(format!("the signal {key}"));
            }
        }
    }
    assert_listed(
        &invented,
        &ONLY_IN_SCANS,
        "No code of this engine puts that there. Read it, or take it out of the scan",
    );
}

/// The test of a check that sets such a value stays green while the check is silent on every server. The tests of the
/// shared packages aren't read, because their scans don't say of which engine they are.
#[test]
fn no_test_of_an_engine_sets_what_its_readers_never_give() {
    let given = Given::read();
    let mut invented = Found::new();
    for engine in culprit_portable_roster::builtin_roster().engines().map(|engine| engine.id().to_string()) {
        for value in given.only_in_tests(&engine) {
            invented.entry((engine.clone(), value)).or_default();
        }
    }
    assert_listed(
        &invented,
        &ONLY_IN_TESTS,
        "Only tests of this engine put that there. Read it, or let the test use what a reader gives",
    );
}

/// A check reports in a scan of this engine or of another one, with only what this engine gives.
#[test]
fn every_check_can_report_on_each_engine_that_runs_it() {
    let given = Given::read();
    let demos = Demo::all();
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = culprit_model::CheckEngines::Admitted(&roster);
    let mut silent = Found::new();
    for engine in roster.engines().map(|engine| engine.id().to_string()) {
        let mut found = BTreeSet::new();
        for demo in &demos {
            let less = analyze(given.only_from(&engine, &demo.scan, &demo.places));
            let less = less.unwrap_or_else(|error| panic!("{} with what {engine} gives: {error}", demo.name));
            found.extend(reporting(&less));
        }
        for check in crate::analysis::all() {
            let info = check.info_in(admitted);
            // Such a check judges the hours that the collector keeps, and a scan has none.
            let needs_hours = super::super::builtins()
                .any(|own| own.declaration().id == info.id && own.declaration().needs_hours.is_some());
            let runs = info.engines.iter().any(|runs| runs.as_str() == engine);
            if runs && !needs_hours && !found.contains(info.id.as_str()) {
                silent.entry((engine.clone(), info.id.to_string())).or_default();
            }
        }
    }
    assert_listed(
        &silent,
        &NOT_SHOWN,
        "No scan shows that this check can find anything with what this engine's readers give. Read what it needs, or \
         add a scan in `fixtures`",
    );
}

/// A check that asks for a number of another engine's server never says that it found nothing. This finds a shared check
/// that does so. It looks for the name of the signal, so it doesn't see an engine that names one and never reads it.
#[test]
fn every_signal_that_a_check_asks_for_is_known_to_each_engine_that_runs_it() {
    let given = Given::read();
    let roster = culprit_portable_roster::builtin_roster();
    let admitted = culprit_model::CheckEngines::Admitted(&roster);
    let mut unread = Vec::new();
    for check in super::super::builtins() {
        let declaration = check.declaration();
        for engine in check.info_in(admitted).engines {
            let policy = &crate::own_policies(&engine).evidence;
            let asked = signals_asked(declaration.requires, policy).into_iter();
            let missing = asked.filter(|key| !given.names_signal(engine.as_str(), key));
            unread.extend(missing.map(|key| format!("{} on {engine} asks for {key}", declaration.id)));
        }
    }
    assert!(unread.is_empty(), "Let the engine say what its server keeps instead: {unread:#?}");
}
