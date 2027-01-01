use super::{Asks, CaseReads, First, Opener, OwnCase, Questions, RegisteredRead, SharedTrigger, Trigger};
use crate::RecipePurpose::{self, Baseline, Investigation};

const ALL: First = First::All("The ship is small.");
const LOG: Opener = Opener::Read("ship.log", ALL);
const PUMPS: Opener = Opener::Read("ship.pumps", ALL);
const NEVER: Opener = Opener::Nothing { reason: "it can't happen at sea" };

const fn case(opened_by: &'static [Opener], asks: Asks) -> CaseReads {
    CaseReads { opened_by, asks }
}

const RUST: OwnCase = ("Rust", case(&[PUMPS], Asks::Reads(&["ship.hull"])));
const FLOOD: OwnCase = ("Flood", case(&[LOG], Asks::Reads(&["ship.pumps", "ship.hull"])));
const NIGHT: OwnCase = ("Night", case(&[NEVER], Asks::Nothing { reason: "nobody can see" }));

const GOOD: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LockWait => case(&[LOG], Asks::Reads(&["ship.doors"])),
        SharedTrigger::ClientWait => case(&[LOG], Asks::OtherCase(SharedTrigger::LockWait)),
        SharedTrigger::LoggedFailure => case(&[Opener::LogFile], Asks::OwnReport),
        _ => case(&[NEVER], Asks::OwnReport),
    },
    own: &[&[RUST, FLOOD, NIGHT]],
    unasked: &[("only the harbour asks", &["ship.papers"])],
    sent: || Ok(vec![]),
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
    let of = |(name, case): OwnCase| GOOD.of(Trigger::Own((name, case.asks)));
    assert_eq!(of(FLOOD).reads(), ["ship.pumps", "ship.hull"]);
    assert!(of(NIGHT).reads().is_empty());
    let hull = of(RUST);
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
        SharedTrigger::LockWait => case(&[LOG], Asks::Reads(&["ship.doors"])),
        _ => case(&[LOG], Asks::OtherCase(SharedTrigger::Deadlock)),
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
    const RADAR: Opener = Opener::Read("ship.radar", ALL);
    const WRONG: &[OwnCase] = &[
        RUST,
        FLOOD,
        ("Fog", case(&[], Asks::OwnReport)),
        ("Iceberg", case(&[RADAR, NEVER], Asks::OwnReport)),
        ("Reef", case(&[RADAR, LOG], Asks::OwnReport)),
        ("Whale", case(&[LOG, Opener::Read("ship.log", First::Anywhere("Whales come by name."))], Asks::OwnReport)),
        ("Squid", case(&[Opener::Read("ship.log", First::Anywhere("Nobody has looked yet."))], Asks::OwnReport)),
    ];
    assert_eq!(
        Questions { own: &[WRONG], ..GOOD }.mistakes(&ship()),
        [
            "Fog: nothing says what opens such a case",
            "Iceberg: a read opens it, and it also says that nothing does",
            "Squid: say which rows are missing, not Read(\"ship.log\", Anywhere(\"Nobody has looked yet.\"))",
            "ship.radar: the engine registers no such read",
        ]
    );
}

#[test]
fn a_read_names_every_kind_that_it_can_show_first() {
    let shown = GOOD.opening_reads();
    assert_eq!(shown.keys().copied().collect::<Vec<_>>(), ["ship.log", "ship.pumps"]);
    assert_eq!(shown["ship.log"], ["ClientWait", "Flood", "LockWait"].into());
}

#[test]
fn a_kind_opens_by_itself_if_a_scheduled_read_or_the_answer_to_an_open_case_shows_it() {
    let log = (Opener::LogFile, "LoggedFailure");
    let rust = (PUMPS, "Rust");
    assert_eq!(GOOD.unopened(|id| id == "ship.log", |_| true), [log]);
    assert_eq!(GOOD.unopened(|id| id == "ship.log", |id| id != "ship.pumps"), [log, rust], "a flood gets no answer");
    let of_the_log = ["LockWait", "ClientWait"].map(|kind| (LOG, kind));
    assert_eq!(
        GOOD.unopened(|_| false, |_| true),
        [&of_the_log[..], &[log, rust, (LOG, "Flood")]].concat(),
        "nobody asks without a case"
    );
    assert_eq!(GOOD.unopened(|_| true, |_| true), [log], "what never happens isn't missing");
}

/// Nobody has to say where the file is if a read brings the log too.
#[test]
fn a_log_file_is_missing_only_as_long_as_no_read_brings_the_log() {
    fn both(trigger: SharedTrigger) -> CaseReads {
        match trigger {
            SharedTrigger::LoggedFailure => case(&[LOG, Opener::LogFile], Asks::OwnReport),
            other => (GOOD.shared)(other),
        }
    }
    let ship = Questions { shared: both, own: &[], ..GOOD };
    let missing = |is_read: bool| {
        let found = ship.unopened(|id| is_read && id == "ship.log", |_| true);
        found.into_iter().filter(|(_, kind)| *kind == "LoggedFailure").map(|(opener, _)| opener).collect::<Vec<_>>()
    };
    assert_eq!(missing(true), []);
    assert_eq!(missing(false), [LOG, Opener::LogFile]);
}

#[test]
fn a_question_names_the_reads_that_open_a_case_for_it() {
    assert_eq!(GOOD.openers_of("ship.doors"), ["ship.log"].into());
    assert_eq!(GOOD.openers_of("ship.hull"), ["ship.log", "ship.pumps"].into(), "a flood asks for it, and rust too");
    assert!(GOOD.openers_of("ship.papers").is_empty());
}
