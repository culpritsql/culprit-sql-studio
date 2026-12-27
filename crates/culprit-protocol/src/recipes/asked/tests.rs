use super::{Asks, Questions, RegisteredRead, SharedTrigger, Trigger};
use crate::RecipePurpose::{self, Baseline, Investigation};

enum MadeUp {
    Rust,
    Flood { rooms: u32 },
    Night,
}

crate::asks!(MadeUp {
    Rust => Asks::Reads(&["ship.hull"]),
    Flood => Asks::Reads(&["ship.pumps", "ship.hull"]),
    Night => Asks::Nothing { reason: "nobody can see" },
});

const GOOD: Questions = Questions {
    shared: |trigger| match trigger {
        SharedTrigger::LockWait => Asks::Reads(&["ship.doors"]),
        SharedTrigger::ClientWait => Asks::OtherCase(SharedTrigger::LockWait),
        SharedTrigger::LongRequest
        | SharedTrigger::Deadlock
        | SharedTrigger::HeavyStatement
        | SharedTrigger::FailingStatement => Asks::OwnReport,
    },
    own: &[MadeUp::ASKS],
    unasked: &[("only the harbour asks", &["ship.papers"])],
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
    assert!(MadeUp::Rust.asks().includes("ship.hull") && !MadeUp::Rust.asks().includes("ship.pumps"));
    assert_eq!(MadeUp::Flood { rooms: 2 }.asks().reads(), ["ship.pumps", "ship.hull"]);
    assert!(MadeUp::Night.asks().reads().is_empty());
    assert_eq!(GOOD.of(Trigger::Own(MadeUp::Rust.own_trigger())).reads(), ["ship.hull"]);
    assert_eq!(GOOD.of(Trigger::Shared(SharedTrigger::LockWait)).reads(), ["ship.doors"]);
    assert_eq!(GOOD.of(Trigger::Shared(SharedTrigger::Deadlock)), Asks::OwnReport);
    let MadeUp::Flood { rooms: 2 } = (MadeUp::Flood { rooms: 2 }) else { panic!() };
    assert_eq!(MadeUp::ASKS.iter().map(|(name, _)| *name).collect::<Vec<_>>(), ["Rust", "Flood", "Night"]);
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
