use super::{Asks, First, Opener, OwnTrigger, Questions, RegisteredRead, SharedTrigger, Trigger};
use crate::RecipePurpose::{self, Baseline, Investigation};

const RUST: OwnTrigger = ("Rust", Asks::Reads(&["ship.hull"]));
const FLOOD: OwnTrigger = ("Flood", Asks::Reads(&["ship.pumps", "ship.hull"]));
const NIGHT: OwnTrigger = ("Night", Asks::Nothing { reason: "nobody can see" });

const ALL: First = First::All("The ship is small.");

const GOOD: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LockWait => Asks::Reads(&["ship.doors"]),
        SharedTrigger::ClientWait => Asks::OtherCase(SharedTrigger::LockWait),
        _ => Asks::OwnReport,
    },
    own: &[&[RUST, FLOOD, NIGHT]],
    unasked: &[("only the harbour asks", &["ship.papers"])],
    opened_by: &[
        (Opener::Read("ship.log", ALL), &["LockWait", "ClientWait", "Flood"]),
        (Opener::Read("ship.pumps", ALL), &["Rust"]),
        (Opener::LogFile, &["LoggedFailure"]),
        (
            Opener::Nothing { reason: "it can't happen at sea" },
            &["LongRequest", "Deadlock", "HeavyStatement", "FailingStatement", "Night"],
        ),
    ],
    statements: |_| Ok(vec![]),
};

fn ship() -> Vec<RegisteredRead<'static>> {
    let read = |id, purpose: RecipePurpose, approved| RegisteredRead { id, purpose, approved };
    vec![
        read("ship.log", Baseline, true),
        read("ship.doors", Investigation, true),
        read("ship.hull", Investigation, true),
        read("ship.pumps", Investigation, true),
        read("ship.papers", Investigation, false),
    ]
}

#[test]
fn a_trigger_says_what_it_asks() {
    assert_eq!(GOOD.of(Trigger::Own(FLOOD)).reads(), ["ship.pumps", "ship.hull"]);
    assert!(GOOD.of(Trigger::Own(NIGHT)).reads().is_empty());
    let hull = GOOD.of(Trigger::Own(RUST));
    assert!(hull.includes("ship.hull") && !hull.includes("ship.pumps"));
    assert_eq!(GOOD.of(Trigger::Shared(SharedTrigger::LockWait)).reads(), ["ship.doors"]);
    assert_eq!(GOOD.of(Trigger::Shared(SharedTrigger::Deadlock)), Asks::OwnReport);
}

#[test]
fn an_investigation_is_asked_for_and_approved_or_says_why_not() {
    assert_eq!(GOOD.mistakes(&ship()), [""; 0]);
}

#[test]
fn whatever_the_declaration_forgets_is_named() {
    let forgotten = |change: fn(&mut Questions), read: &str| {
        let mut questions = GOOD;
        change(&mut questions);
        let mistakes = questions.mistakes(&ship());
        assert!(matches!(mistakes.as_slice(), [only] if only.starts_with(read)), "{mistakes:?}");
    };
    forgotten(|questions| questions.unasked = &[], "ship.papers");
    forgotten(|questions| questions.unasked = &[("no reason", &["ship.papers", "ship.doors"])], "ship.doors");
    forgotten(|questions| questions.unasked = &[("sunk", &["ship.papers", "ship.anchor"])], "ship.anchor");
    let mut questions = GOOD;
    questions.shared = |trigger| match trigger {
        SharedTrigger::LockWait => Asks::Reads(&["ship.doors"]),
        _ => Asks::OtherCase(SharedTrigger::Deadlock),
    };
    let mistakes = questions.mistakes(&ship());
    assert_eq!(mistakes.len(), SharedTrigger::ALL.len() - 1, "only a lock wait asks: {mistakes:?}");
    assert!(mistakes[0].starts_with("LongRequest"), "{mistakes:?}");
}

#[test]
fn a_new_read_has_to_be_asked_for_and_an_asked_one_approved() {
    let mut reads = ship();
    reads.push(RegisteredRead { id: "ship.radar", purpose: Investigation, approved: true });
    assert_eq!(GOOD.mistakes(&reads), ["ship.radar: no case asks for it, and nothing says why"]);
    let mut reads = ship();
    reads[1].approved = false;
    assert_eq!(GOOD.mistakes(&reads), ["ship.doors: a case asks for it, and nobody has approved its cost"]);
    reads[1].purpose = Baseline;
    assert_eq!(GOOD.mistakes(&reads), ["ship.doors: the engine registers no such investigation"]);
}

#[test]
fn every_kind_of_case_says_what_opens_it() {
    let said = |opened_by| Questions { opened_by, ..GOOD }.mistakes(&ship());
    let without_the_last: &'static [_] = GOOD.opened_by.split_last().unwrap().1;
    let missing = said(without_the_last);
    let forgotten = ["Deadlock", "FailingStatement", "HeavyStatement", "LongRequest", "Night"];
    assert_eq!(missing, forgotten.map(|kind| format!("{kind}: nothing says what opens such a case")));
    const NOTHING: (Opener, &[&str]) = (Opener::Nothing { reason: "calm" }, SharedTrigger::NAMES);
    const WRONG: &[(Opener, &[&str])] = &[
        NOTHING,
        (Opener::Read("ship.radar", ALL), &["Rust", "Flood", "Night", "Iceberg"]),
        (Opener::LogFile, &["Deadlock"]),
    ];
    assert_eq!(
        said(WRONG),
        [
            "Deadlock: a read opens it, and it is listed as never opened",
            "Iceberg: the engine has no such kind of case",
            "ship.radar: the engine registers no such read",
        ]
    );
}

#[test]
fn a_kind_opens_by_itself_if_a_scheduled_read_or_the_answer_to_an_open_case_shows_it() {
    let log = (Opener::LogFile, "LoggedFailure");
    let rust = (Opener::Read("ship.pumps", ALL), "Rust");
    assert_eq!(GOOD.unopened(|id| id == "ship.log", |_| true), [log]);
    assert_eq!(GOOD.unopened(|id| id == "ship.log", |id| id != "ship.pumps"), [rust, log], "a flood gets no answer");
    let of_the_log = ["LockWait", "ClientWait", "Flood"].map(|kind| (Opener::Read("ship.log", ALL), kind));
    assert_eq!(
        GOOD.unopened(|_| false, |_| true),
        [&of_the_log[..], &[rust, log]].concat(),
        "nobody asks without a case"
    );
}

#[test]
fn a_question_names_the_reads_that_open_a_case_for_it() {
    assert_eq!(GOOD.openers_of("ship.doors"), ["ship.log"].into());
    assert_eq!(GOOD.openers_of("ship.hull"), ["ship.log", "ship.pumps"].into(), "a flood asks for it, and rust too");
    assert!(GOOD.openers_of("ship.papers").is_empty());
}
