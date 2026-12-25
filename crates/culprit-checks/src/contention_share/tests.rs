use super::*;
use culprit_check_kit::test_support::{ScanFixture, findings};
use culprit_model::{
    finding::Finding,
    workload::{family::RecordedWork, share::LongestWaiter},
};

const MINUTE: f64 = 60_000.0;
const UPDATE: &str = "UPDATE app.orders SET state = 1 WHERE id = 7";

/// The IDs of the fixture's statement and of one that this hour doesn't list.
fn known() -> StatementId {
    let fixture = ScanFixture::healthy().recorded_hash("0A", &[("update", RecordedWork::nothing())]).admit();
    fixture.base().fields().workload.as_ref().unwrap().contributors.as_ref().unwrap().statements[0].id.clone()
}

fn unknown() -> StatementId {
    StatementId::HashOnly { hash: "0B".into(), schema: None }
}

fn wait(class: WaitClass, minutes: f64, longest: Option<(StatementId, f64)>) -> ContendedWait {
    let longest = longest.map(|(statement, minutes)| LongestWaiter { statement, waited_ms: minutes * MINUTE });
    ContendedWait { class, waited_ms: minutes * MINUTE, longest }
}

fn found(read: u16, elapsed: f64, waits: Vec<ContendedWait>) -> Vec<Finding> {
    let scan = ScanFixture::healthy()
        .query("update", UPDATE, |_| {})
        .recorded_hash("0A", &[("update", RecordedWork::nothing())])
        .contended(read, elapsed * MINUTE, waits);
    findings(&scan.admit(), &ContentionShareDiagnosis)
}

#[test]
fn a_day_in_which_statements_waited_for_each_other_names_what_waited_longest() {
    let locks = wait(WaitClass::Lock, 5.0, Some((known(), 4.0)));
    let latches = wait(WaitClass::Latch, 2.0, Some((unknown(), 2.0)));
    let findings = found(22, 23.0, vec![latches, locks]);
    let [finding] = findings.as_slice() else { panic!("{findings:#?}") };
    assert_eq!((finding.id.as_str(), finding.severity), ("contention-share:day", Severity::Medium));
    assert_eq!(finding.title, "Statements spent 30% of the last 24 hours' run time waiting for each other");
    for said in [
        "ran for 23 min and waited for each other for 7 min of it",
        "Waits for locks took 5 min",
        "Waits for latches, which are short locks on pages in memory, took 2 min",
        "The statement with the hash 0B waited longest",
        "read 22 of these 24 hours",
        "doesn't say who made them wait",
    ] {
        assert!(finding.summary.contains(said), "{said}: {}", finding.summary);
    }
    let of = |said| finding.summary.find(said).unwrap();
    assert!(of("Waits for locks") < of("Waits for latches"), "the longest first: {}", finding.summary);
    assert!(finding.fix.as_ref().unwrap().summary.contains("transactions"));
    assert_eq!(finding.queries.iter().map(|query| query.id.as_str()).collect::<Vec<_>>(), ["update"]);
    assert_eq!(finding.impact.db_time_share, Some(7.0 / 23.0));
    let day = Outlook::WaitsForEachOther { waited_ms: 7.0 * MINUTE, elapsed_ms: 23.0 * MINUTE, hours: 24, read: 22 };
    assert_eq!(finding.facts.outlook, Some(day));
}

#[test]
fn a_statement_that_this_hour_knows_under_another_id_is_still_named_by_its_query() {
    let locks = wait(WaitClass::Lock, 5.0, Some((unknown(), 4.0)));
    let scan = ScanFixture::healthy()
        .query("update", UPDATE, |_| {})
        .recorded_hash("0A", &[("update", RecordedWork::nothing())])
        .goes_on_as(unknown())
        .contended(24, 10.0 * MINUTE, vec![locks]);
    let findings = findings(&scan.admit(), &ContentionShareDiagnosis);
    let [finding] = findings.as_slice() else { panic!("{findings:#?}") };
    assert_eq!(finding.queries.iter().map(|query| query.id.as_str()).collect::<Vec<_>>(), ["update"]);
    assert!(!finding.summary.contains("The statement with the hash"), "{}", finding.summary);
}

#[test]
fn it_takes_a_quarter_of_the_time_and_five_minutes_and_twenty_hours() {
    let locks = |minutes| vec![wait(WaitClass::Lock, minutes, None)];
    assert_eq!(found(20, 20.0, locks(5.0)).len(), 1);
    assert_eq!(found(24, 20.1, locks(5.0)), [], "less than a quarter");
    assert_eq!(found(24, 10.0, locks(4.9)), [], "nearly half, but of very little");
    assert_eq!(found(19, 20.0, locks(5.0)), [], "nobody knows the rest of the day");
    assert_eq!(found(24, 0.0, Vec::new()), [], "nothing ran");
}

#[test]
fn both_kinds_count_together() {
    let both = |latches| vec![wait(WaitClass::Lock, 3.0, None), wait(WaitClass::Latch, latches, None)];
    assert_eq!((found(24, 20.0, both(2.0)).len(), found(24, 20.0, both(1.9)).len()), (1, 0));
}

#[test]
fn a_scan_has_nothing_to_say_about_a_day_that_nobody_kept() {
    let scan = ScanFixture::healthy().query("update", UPDATE, |_| {}).admit();
    assert!(!scan.scan().is_for(&DECLARATION));
    let short = ScanFixture::healthy().query("update", UPDATE, |_| {}).contended(3, MINUTE, Vec::new()).admit();
    let assessed = culprit_check_kit::evidence::requirements::assess_in(
        DECLARATION.requires,
        short.base(),
        culprit_model::engine_access::EngineAccess::admitted(short.engine()),
    );
    assert!(short.scan().is_for(&DECLARATION));
    let culprit_model::check_evidence::CheckEvidence::Insufficient(reason) = assessed else { panic!("{assessed:?}") };
    assert!(reason.to_string().contains("only 3 of the last 24 hours"), "{reason}");
}
