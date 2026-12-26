use super::*;
use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings};
use culprit_model::{LocalizedText, finding::Finding, message, wait_resources::SharedThing};

fn wait(hours: u16, mostly: Option<(&str, u16)>) -> RepeatedWait {
    RepeatedWait {
        thing: SharedThing {
            subject: CauseSubject::Shared { resource: "2:1:122".into() },
            name: LocalizedText::new(message!("core.blocking.lock.any_on", object = "page 122")),
            about: Some(LocalizedText::new(message!("check.operational_errors.summary.shared"))),
            advice: None,
            of_the_server: true,
        },
        hours,
        of: 24,
        most_at_once: 9,
        mostly: mostly.map(|(name, hours)| (name.to_owned(), hours)),
    }
}

fn found(waits: impl IntoIterator<Item = RepeatedWait>) -> Vec<Finding> {
    findings(&ScanFixture::healthy().admit().with_repeated_waits(waits), &RepeatedWaitDiagnosis)
}

#[test]
fn three_hours_make_a_warning_that_names_the_thing_and_who_waited_most() {
    let findings = found([wait(3, Some(("orders-api", 2)))]);
    let [finding] = findings.as_slice() else { panic!("{findings:#?}") };
    assert_reports("repeated-wait:2:1:122", Severity::Low, vec![finding.clone()]);
    assert_eq!(finding.title, "Many sessions waited for a lock on page 122 at once in at least 3 of the last 24 hours");
    for said in [
        "Up to 9 sessions waited",
        "In 2 of these hours, most of them came from orders-api.",
        "belongs to the whole server",
        "It is context for the whole server",
    ] {
        assert!(finding.summary.contains(said), "{said}: {}", finding.summary);
    }
    assert!(finding.fix.as_ref().unwrap().summary.contains("orders-api"));
    let again = Outlook::SameThingAgain {
        thing: CauseSubject::Shared { resource: "2:1:122".into() },
        of_the_server: true,
        hours: 3,
        of: 24,
        at_once: 9,
    };
    assert_eq!(finding.facts.outlook, Some(again));
    assert_eq!(found([wait(2, None)]), [], "twice can be chance");
}

#[test]
fn what_is_known_to_help_comes_before_a_search_for_the_reason() {
    let mut own = wait(4, Some(("orders-api", 3)));
    own.thing.advice = Some(LocalizedText::new(message!("check.heavy_query.fix.storage.unnecessary")));
    let [finding] = found([own]).try_into().unwrap();
    assert_eq!(finding.fix.unwrap().summary, "Check whether it reads unnecessary rows or columns.");
}

#[test]
fn without_an_application_that_leads_it_speaks_of_sessions() {
    let mut own = wait(4, None);
    (own.thing.of_the_server, own.thing.about) = (false, None);
    let [finding] = found([own]).try_into().unwrap();
    assert!(!finding.summary.contains("most of them came from"), "{}", finding.summary);
    assert!(!finding.summary.contains("whole server"), "{}", finding.summary);
    assert!(finding.fix.unwrap().summary.starts_with("Find out what these sessions do"));
}

#[test]
fn a_scan_has_nothing_to_say_about_hours_that_nobody_kept() {
    let scan = ScanFixture::healthy().admit();
    assert!(!scan.scan().is_for(&DECLARATION));
    assert!(ScanFixture::healthy().admit().with_repeated_waits([]).scan().is_for(&DECLARATION));
}
