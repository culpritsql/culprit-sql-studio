//! Who gives way when a step or the saved state takes more than it may.
use super::*;

const STATE: i64 = MAX_CHECKPOINT_BYTES as i64;
const STEP: i64 = stored::MAX_UPDATE_BYTES as i64;

fn taken(state: i64, step: i64) -> Taken {
    Taken { incidents: BTreeMap::new(), steps: BTreeMap::new(), state, step }
}
fn one(turn: Turn, incident: &str, in_state: i64, in_step: i64) -> GivesWay<'_> {
    GivesWay { turn, incident, in_state, in_step }
}
fn who_gives_way(mut taken: Taken, steps: Vec<GivesWay<'_>>) -> Vec<String> {
    let waits = who_waits(&mut taken, steps);
    assert!(taken.fits());
    assert!(waits.values().all(|why| matches!(why, StepRefused::NoRoom)));
    waits.into_keys().collect()
}

#[test]
fn the_least_serious_new_incident_waits_first_and_an_end_only_when_nothing_else_is_left() {
    let turns = ["6 least serious", "5 worst", "4 grew most", "3 grew", "2 changed", "1 ended"];
    // So many bytes too many, and how many of them have to wait for that.
    for (too_many, count) in [(1, 1), (200, 1), (201, 2), (400, 2), (401, 3), (440, 3), (441, 4), (501, 5), (551, 6)] {
        let steps = vec![
            one(Turn::Ended(Reverse(90)), "1 ended", 10, 90),
            one(Turn::Changed(Reverse(50)), "2 changed", 0, 50),
            one(Turn::Grew(Reverse(20)), "3 grew", 20, 60),
            one(Turn::New(Reverse(0)), "5 worst", 100, 200),
            one(Turn::Grew(Reverse(30)), "4 grew most", 30, 40),
            one(Turn::New(Reverse(1)), "6 least serious", 100, 200),
        ];
        let mut expected = turns[..count].to_vec();
        expected.sort_unstable();
        assert_eq!(who_gives_way(taken(STATE - 1_000, STEP + too_many), steps), expected, "{too_many}");
    }
}

/// One that made room for others itself is in the step, and no longer in the state.
#[test]
fn a_step_that_frees_nothing_where_room_is_missing_is_saved() {
    let steps = || vec![one(Turn::New(Reverse(1)), "gone", 0, 200), one(Turn::New(Reverse(0)), "worst", 100, 200)];
    assert_eq!(who_gives_way(taken(STATE + 1, STEP - 1_000), steps()), ["worst"]);
    assert_eq!(who_gives_way(taken(STATE - 1_000, STEP + 1), steps()), ["gone"]);
    assert_eq!(who_gives_way(taken(STATE + 1, STEP + 1), steps()), ["gone", "worst"]);
}
