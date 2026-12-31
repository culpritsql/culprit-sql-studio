use super::*;
use culprit_model::{
    error::HttpFailure,
    error_detail::{CollectionStop, DeliveryProblem},
    locate_error,
};

const MINUTE: i64 = 60_000;
const NOW: i64 = 1_700_000_000_000;

fn damaged() -> Error {
    locate_error!(OutboxProblem::Integrity.error(), "outbox.test.damaged")
}
fn other() -> Error {
    locate_error!(OutboxProblem::Integrity.error(), "outbox.test.other")
}
/// The minutes from now until the next try, or None once the piece is given up.
fn pause(fate: Fate, now: i64) -> Option<i64> {
    match fate {
        Fate::Rests { until_ms, .. } => Some((until_ms - now) / MINUTE),
        Fate::GivenUp { .. } => None,
    }
}

#[test]
fn a_piece_rests_longer_each_time_and_is_given_up_after_its_tries() {
    for (stage, pauses) in [(Stage::Analysis, vec![1, 2, 4]), (Stage::Delivery, vec![1, 2, 4, 8, 8])] {
        let mut failing = Failing::default();
        let mut now = NOW;
        for (before, minutes) in pauses.iter().enumerate() {
            let fate = failing.failed(Failed::new(stage, "bad"), &damaged(), now);
            assert_eq!(fate, Fate::Rests { failures: before as u32 + 1, until_ms: now + minutes * MINUTE });
            assert!(failing.waits(stage, "bad", now + minutes * MINUTE - 1), "{stage:?} rests for {minutes} min");
            assert!(!failing.waits(stage, "bad", now + minutes * MINUTE), "{stage:?} is tried after {minutes} min");
            assert!(!failing.waits(stage, "good", now) && !failing.stage_waits(stage, now), "only the piece rests");
            assert_eq!(failing.resting(stage, now).map(|(piece, _)| piece).collect::<Vec<_>>(), ["bad"]);
            now += minutes * MINUTE;
        }
        let tries = pauses.len() as u32 + 1;
        let fate = failing.failed(Failed::new(stage, "bad"), &damaged(), now);
        assert_eq!((fate, stage.tries()), (Fate::GivenUp { failures: tries }, Some(tries)));
        assert_eq!(failing.broken(stage, now), None, "one bad piece is no broken stage");
        assert!(!failing.waits(stage, "bad", now), "if it is still there, the next try ends it");
        assert!(failing.failed(Failed::new(stage, "bad"), &damaged(), now).is_given_up());
        assert!(failing.given_up(stage, "bad").is_some() && failing.given_up(stage, "good").is_none());
        assert_eq!((failing.resting(stage, now).count(), failing.given_up_in_all(stage)), (0, 1));
        let (piece, why) = failing.given_up_today(stage, now).next().unwrap();
        assert_eq!((piece, why.rule.as_str(), why.failures), ("bad", "outbox.test.damaged", tries + 1));
    }
}

#[test]
fn an_error_that_no_other_try_can_change_gives_the_piece_up_at_once() {
    let mut failing = Failing::default();
    let failed = Failed { is_final: true, ..Failed::new(Stage::Delivery, "bad") };
    assert!(failing.failed(failed, &damaged(), NOW).is_given_up());
    assert!(failing.failed(failed, &damaged(), NOW).is_given_up());
    assert_eq!(failing.given_up_in_all(Stage::Delivery), 1, "it is counted once");
    for piece in ["a", "b", "c"] {
        failing.failed(Failed::new(Stage::Delivery, piece), &damaged(), NOW);
    }
    assert!(failing.broken(Stage::Delivery, NOW).is_some());
    let again = failing.failed(Failed::new(Stage::Delivery, "bad"), &damaged(), NOW);
    assert!(again.is_given_up(), "it was over before the stage broke");
    assert_eq!(failing.given_up_in_all(Stage::Delivery), 1);
}

#[test]
fn three_pieces_in_a_row_with_the_same_reason_mean_that_the_stage_is_broken() {
    let mut failing = Failing::default();
    let mut fail = |piece: &str, error: Error, now| failing.failed(Failed::new(Stage::Analysis, piece), &error, now);
    // The same piece again, and another reason, are no sign of it.
    for (piece, error) in [("a", damaged()), ("a", damaged()), ("b", damaged()), ("c", other()), ("d", damaged())] {
        fail(piece, error, NOW);
    }
    fail("e", damaged(), NOW);
    assert_eq!(failing.broken(Stage::Analysis, NOW), None);
    assert!(!failing.stage_waits(Stage::Analysis, NOW));
    let mut now = NOW;
    let mut together = failing.clone();
    for piece in ["f", "g", "h", "i"] {
        together.failed(Failed::new(Stage::Analysis, piece), &damaged(), NOW);
        assert!(!together.stage_waits(Stage::Analysis, NOW + MINUTE), "{piece} failed in the same try of the stage");
    }
    for (tried, minutes) in [1, 2, 4, 8, 8, 8].into_iter().enumerate() {
        let fate = failing.failed(Failed::new(Stage::Analysis, "f"), &damaged(), now);
        assert!(matches!(fate, Fate::Rests { failures: 1, .. }), "whatever the number of tries: {tried}: {fate:?}");
        assert_eq!(failing.broken(Stage::Analysis, now), Some("outbox.test.damaged"));
        assert!(failing.stage_waits(Stage::Analysis, now + minutes * MINUTE - 1));
        assert!(failing.waits(Stage::Analysis, "new", now + minutes * MINUTE - 1), "the others wait as well");
        assert!(!failing.stage_waits(Stage::Analysis, now + minutes * MINUTE));
        assert!(failing.waits(Stage::Analysis, "f", now + minutes * MINUTE), "another piece is tried first");
        assert!(!failing.stage_waits(Stage::Delivery, now), "the other stages go on");
        now += 2 * minutes * MINUTE;
    }
    assert_eq!(failing.given_up_in_all(Stage::Analysis), 0);
    assert!(failing.went_well(Stage::Analysis, "new"));
    assert_eq!((failing.broken(Stage::Analysis, now), failing.stage_waits(Stage::Analysis, now)), (None, false));
    let tries = failing.pieces(Stage::Analysis).map(|(piece, why)| (piece, why.failures)).collect::<Vec<_>>();
    assert_eq!(tries, [("a", 2), ("b", 1), ("c", 1), ("d", 1), ("e", 1), ("f", 1)]);
}

#[test]
fn a_stage_that_is_broken_for_days_knows_only_the_pieces_of_the_last_hour() {
    let mut failing = Failing::default();
    let mut now = NOW;
    for piece in 0..1_000 {
        failing.failed(Failed::new(Stage::Analysis, &piece.to_string()), &damaged(), now);
        while failing.stage_waits(Stage::Analysis, now) {
            now += MINUTE;
        }
    }
    assert!((7..=8).contains(&failing.pieces(Stage::Analysis).count()), "one in eight minutes: {failing:?}");
    assert_eq!(failing.given_up_in_all(Stage::Analysis), 0);
}

#[test]
fn many_bad_pieces_of_one_connection_are_no_broken_stage_unless_it_is_the_only_one() {
    for (connections, broken_after) in [(1, 3), (2, 6), (3, 8), (50, 8)] {
        let mut failing = Failing::default();
        let of = ["orders"; 5].into_iter().chain(["items"; 2]).chain(["users"]);
        for (failed, connection) in (1..).zip(of) {
            let piece = failed.to_string();
            let failed_one =
                Failed { connection: Some(connection), connections, ..Failed::new(Stage::Questions, &piece) };
            failing.failed(failed_one, &damaged(), NOW);
            let is_broken = failing.broken(Stage::Questions, NOW).is_some();
            assert_eq!(is_broken, failed >= broken_after, "{failed} pieces failed, and there are {connections}");
        }
    }
}

/// Whoever holds a piece already lets go of it only for its own sake.
#[test]
fn a_piece_is_held_back_by_its_own_tries_and_not_by_those_of_the_others() {
    let mut failing = Failing::default();
    for failures in 1..=5 {
        failing.failed(Failed::new(Stage::Questions, "a"), &damaged(), NOW);
        let due = NOW + pause_ms(failures);
        assert!(failing.held_back(Stage::Questions, "a", due - 1).is_some_and(|piece| !piece.given_up));
        assert!(failing.held_back(Stage::Questions, "a", due).is_none());
    }
    failing.failed(Failed::new(Stage::Questions, "a"), &damaged(), NOW);
    let given_up = failing.held_back(Stage::Questions, "a", NOW + 1_000 * MINUTE).unwrap();
    assert!(given_up.given_up && given_up.failures == 6);

    for piece in ["b", "c", "d"] {
        failing.failed(Failed::new(Stage::Questions, piece), &damaged(), NOW);
    }
    assert!(failing.stage_waits(Stage::Questions, NOW) && failing.waits(Stage::Questions, "e", NOW));
    assert!(failing.held_back(Stage::Questions, "e", NOW).is_none());
}

/// A question that can be asked again and again, and whose answer is never usable.
#[test]
fn a_step_that_goes_well_ends_a_broken_stage_and_leaves_the_tries_of_its_pieces() {
    let mut failing = Failing::default();
    assert!(!failing.stage_works(Stage::Questions), "nothing is known about it");
    for failures in 1..=5 {
        let fate = failing.failed(Failed::new(Stage::Questions, "a"), &damaged(), NOW);
        assert_eq!(fate, Fate::Rests { failures, until_ms: NOW + pause_ms(failures) });
        assert!(failing.stage_works(Stage::Questions), "one failure less in a row");
        assert!(!failing.stage_works(Stage::Questions), "that is no news");
    }
    assert!(failing.failed(Failed::new(Stage::Questions, "a"), &damaged(), NOW).is_given_up());

    for piece in ["b", "c", "d"] {
        failing.failed(Failed::new(Stage::Questions, piece), &damaged(), NOW);
    }
    assert!(failing.broken(Stage::Questions, NOW).is_some());
    assert!(failing.stage_works(Stage::Questions));
    assert!(failing.broken(Stage::Questions, NOW).is_none());
    assert_eq!(failing.resting(Stage::Questions, NOW).count(), 3);
    assert!(failing.went_well(Stage::Questions, "b"));
    assert_eq!(failing.resting(Stage::Questions, NOW).count(), 2);
    assert!(!failing.went_well(Stage::Questions, "b"));
}

/// Also when all of them break the same rule, and when the stage is broken for another reason.
#[test]
fn a_piece_that_breaks_a_rule_itself_is_given_up_and_says_nothing_about_the_stage() {
    for is_broken in [false, true] {
        let mut failing = Failing::default();
        for piece in ["a", "b", "c"].into_iter().filter(|_| is_broken) {
            failing.failed(Failed::new(Stage::Questions, piece), &damaged(), NOW);
        }
        let own = |piece| Failed { is_own_fault: true, ..Failed::new(Stage::Questions, piece) };
        for failures in 1..=6 {
            for piece in ["x", "y", "z", "w"] {
                let fate = failing.failed(own(piece), &other(), NOW);
                assert_eq!(fate.is_given_up(), failures == 6, "{piece} failed {failures} times: {fate:?}");
            }
        }
        assert_eq!(failing.broken(Stage::Questions, NOW).is_some(), is_broken);
        assert!(failing.failed(Failed { is_final: true, ..own("last") }, &other(), NOW).is_given_up());
        assert_eq!(failing.given_up_in_all(Stage::Questions), 5);
        assert!(!failing.stage_waits(Stage::Questions, NOW + MINUTE), "the stage rests no longer for them");
    }
}

#[test]
fn in_a_broken_stage_a_new_piece_goes_first_and_then_the_others_in_turn() {
    let mut failing = Failing::default();
    let mut now = NOW;
    for piece in ["a", "b", "c"] {
        failing.failed(Failed::new(Stage::Analysis, piece), &damaged(), now);
    }
    // The stage rests for 1, 2, 4, 8 and 8 minutes, and nobody brings a new piece.
    for (minutes, next) in [(1, "a"), (2, "b"), (4, "c"), (8, "a"), (8, "b"), (8, "c")] {
        now += minutes * MINUTE;
        assert!(failing.waits(Stage::Analysis, "new", now - 1) && !failing.waits(Stage::Analysis, "new", now));
        assert!(["a", "b", "c"].iter().all(|piece| failing.waits(Stage::Analysis, piece, now)), "after {minutes} min");
        now += MINUTE;
        let due = ["a", "b", "c"].into_iter().filter(|piece| !failing.waits(Stage::Analysis, piece, now));
        assert_eq!(due.collect::<Vec<_>>(), [next], "after {minutes} min");
        failing.failed(Failed::new(Stage::Analysis, next), &damaged(), now);
    }
    assert!(failing.went_well(Stage::Analysis, "new"));
    assert!(["a", "b", "c"].iter().all(|piece| !failing.waits(Stage::Analysis, piece, now + 9 * MINUTE)));
    let tries = failing.pieces(Stage::Analysis).map(|(_, why)| why.failures).collect::<Vec<_>>();
    assert_eq!(tries, [1, 1, 1], "what failed while the stage was broken doesn't count");
}

/// The later samples of a database all wait behind the one that fails, so no other piece could show that the stage works.
#[test]
fn an_analysis_that_seems_to_be_broken_tests_itself_after_its_tries_and_the_other_stages_never_do() {
    for (stage, tests) in [(Stage::Analysis, true), (Stage::Archive, false), (Stage::Questions, false)] {
        let mut failing = Failing::default();
        let mut now = NOW;
        for (tried, piece) in (1..).zip(["a", "b", "c", "a", "b", "c"]) {
            let fate = failing.failed(Failed::new(stage, piece), &damaged(), now);
            assert!(!fate.is_given_up(), "{stage:?} {tried}: {fate:?}");
            // The third one shows that the stage is broken, and with it these are its first four tries.
            assert_eq!(failing.has_to_test_itself(stage, piece), tests && tried == 6, "{stage:?} {tried}");
            now = failing.0[&stage].rests_until_ms.unwrap_or(now);
        }
        assert!(failing.broken(stage, now).is_some());
    }
}

/// While the stage seems to be broken, each try comes after its rest. Several at once would count as one.
fn fail_until(failing: &mut Failing, piece: &str, tries: u32, now: &mut i64) {
    for tried in 1..=tries {
        assert!(!failing.has_to_test_itself(Stage::Analysis, piece), "{piece} {tried}");
        let fate = failing.failed(Failed::new(Stage::Analysis, piece), &damaged(), *now);
        assert!(!fate.is_given_up(), "{piece} {tried}: {fate:?}");
        *now = failing.0[&Stage::Analysis].rests_until_ms.unwrap_or(*now);
    }
    assert!(failing.has_to_test_itself(Stage::Analysis, piece), "{piece}");
}

#[test]
fn a_sample_that_can_end_without_findings_was_at_fault_and_the_next_ones_cost_only_themselves() {
    let mut failing = Failing::default();
    for piece in ["a", "b"] {
        failing.failed(Failed::new(Stage::Analysis, piece), &damaged(), NOW);
    }
    let mut now = NOW;
    fail_until(&mut failing, "c", 4, &mut now);
    assert!(failing.finished_without(Stage::Analysis, "c", true), "it's news");
    assert!(!failing.finished_without(Stage::Analysis, "c", true), "and only once");
    assert_eq!((failing.broken(Stage::Analysis, now), failing.given_up_in_all(Stage::Analysis)), (None, 1));
    assert!(failing.given_up(Stage::Analysis, "c").is_some() && !failing.stage_waits(Stage::Analysis, now));
    // The stage isn't blamed any more for what fails there. The first two already had one try.
    let mut failing: Failing = serde_json::from_str(&serde_json::to_string(&failing).unwrap()).unwrap();
    for (over, (piece, tries)) in (2..).zip([("a", 3), ("b", 3), ("d", 4), ("e", 4)]) {
        fail_until(&mut failing, piece, tries, &mut now);
        assert!(failing.broken(Stage::Analysis, now).is_none());
        failing.finished_without(Stage::Analysis, piece, true);
        assert_eq!(failing.given_up_in_all(Stage::Analysis), over);
    }
    // Another place in the code says nothing about the pieces.
    for piece in ["f", "g", "h"] {
        failing.failed(Failed::new(Stage::Analysis, piece), &other(), now);
    }
    assert!(failing.broken(Stage::Analysis, now).is_some());
}

/// The disk is full or damaged. Then no sample may be lost, whatever an earlier one showed.
#[test]
fn a_sample_that_cannot_even_end_without_findings_stays_and_the_stage_is_at_fault() {
    let mut failing = Failing::default();
    failing.failed(Failed::new(Stage::Analysis, "bad"), &damaged(), NOW);
    assert!(failing.finished_without(Stage::Analysis, "bad", true));
    let mut now = NOW;
    fail_until(&mut failing, "a", 4, &mut now);
    assert_eq!(now, NOW, "the stage has no rest, because an earlier piece was at fault");
    assert!(!failing.finished_without(Stage::Analysis, "a", false));
    for piece in ["a", "b", "c"] {
        assert!(!failing.failed(Failed::new(Stage::Analysis, piece), &damaged(), NOW).is_given_up(), "{piece}");
    }
    assert!(failing.broken(Stage::Analysis, NOW).is_some());
    assert_eq!(failing.given_up_in_all(Stage::Analysis), 1);
}

/// Each success of another piece ends the row, so the stage is broken only for a moment again and again.
#[test]
fn three_bad_pieces_among_good_ones_are_given_up_and_the_good_ones_go_on() {
    let mut failing = Failing::default();
    let (mut good, mut over) = (0, vec![]);
    for minute in 0..60 {
        let now = NOW + minute * MINUTE;
        for (piece, connection) in [("a", "orders"), ("b", "items"), ("c", "users")] {
            if failing.given_up(Stage::Questions, piece).is_some() || failing.waits(Stage::Questions, piece, now) {
                continue;
            }
            let failed =
                Failed { connection: Some(connection), connections: 50, ..Failed::new(Stage::Questions, piece) };
            if failing.failed(failed, &damaged(), now).is_given_up() {
                over.push(piece);
            }
        }
        if !failing.stage_waits(Stage::Questions, now) {
            failing.went_well(Stage::Questions, "good");
            good += 1;
        }
        assert!(minute < 35 || over.len() == 3, "after {minute} min: {over:?}");
    }
    assert!(good >= 55, "{good} of 60 minutes");
}

#[test]
fn a_piece_that_went_well_is_forgotten_and_the_others_are_not() {
    let mut failing = Failing::default();
    assert!(!failing.went_well(Stage::Delivery, "a"), "there is nothing to save");
    let gone = Failed { is_final: true, ..Failed::new(Stage::Delivery, "gone") };
    failing.failed(gone, &other(), NOW);
    failing.failed(Failed::new(Stage::Delivery, "a"), &damaged(), NOW);
    failing.failed(Failed::new(Stage::Delivery, "b"), &damaged(), NOW);
    assert!(failing.went_well(Stage::Delivery, "a"));
    assert!(!failing.went_well(Stage::Delivery, "a"));
    let known = ["a", "b", "gone"].map(|piece| failing.knows(Stage::Delivery, piece));
    assert_eq!(known, [false, true, true]);
    failing.failed(Failed::new(Stage::Delivery, "c"), &damaged(), NOW);
    assert_eq!(failing.broken(Stage::Delivery, NOW), None, "two in a row since something went well");
}

#[test]
fn work_that_comes_back_anyway_is_never_given_up() {
    for stage in [Stage::Synthesis, Stage::Analysis] {
        let mut failing = Failing::default();
        let mut now = NOW;
        for minutes in [1, 2] {
            let fate = failing.failed(Failed::turn(stage), &damaged(), now);
            assert_eq!(pause(fate, now), Some(minutes), "{stage:?}");
            now += minutes * MINUTE;
        }
        for _ in 0..20 {
            let Fate::Rests { until_ms, .. } = failing.failed(Failed::turn(stage), &damaged(), now) else {
                panic!("a turn of {stage:?} was given up")
            };
            assert_eq!(failing.broken(stage, now), Some("outbox.test.damaged"), "a turn that never goes well");
            now = until_ms;
        }
    }
    let mut failing = Failing::default();
    for _ in 0..20 {
        assert!(!failing.failed(Failed::new(Stage::Upkeep, "piece"), &damaged(), NOW).is_given_up());
    }
}

#[test]
fn the_group_of_a_piece_waits_until_the_piece_is_tried_again_or_given_up() {
    let mut failing = Failing::default();
    let failed = Failed { group: Some("orders"), ..Failed::new(Stage::Analysis, "a") };
    failing.failed(failed, &damaged(), NOW);
    assert!(failing.given_up(Stage::Analysis, "a").is_none());
    let waiting = |failing: &Failing, now| failing.waiting_groups(Stage::Analysis, now).count();
    assert_eq!((waiting(&failing, NOW), waiting(&failing, NOW + MINUTE)), (1, 0));
    failing.failed(Failed { is_final: true, ..failed }, &damaged(), NOW);
    assert_eq!(waiting(&failing, NOW), 0);
}

#[test]
fn a_clock_that_was_set_back_holds_nothing_and_old_pieces_are_forgotten() {
    let mut failing = Failing::default();
    for piece in ["a", "b", "c"] {
        failing.failed(Failed::new(Stage::Analysis, piece), &damaged(), NOW);
    }
    let before = NOW - 3 * 60 * MINUTE;
    assert!(!failing.stage_waits(Stage::Analysis, before) && !failing.waits(Stage::Analysis, "a", before));
    let later = NOW + 3 * 60 * MINUTE;
    assert_eq!(failing.resting(Stage::Analysis, later).count(), 0, "it left its queue by another way");
    failing.failed(Failed::new(Stage::Analysis, "d"), &other(), later);
    assert!(!failing.knows(Stage::Analysis, "a") && failing.knows(Stage::Analysis, "d"));
}

#[test]
fn a_broken_stage_that_had_nothing_to_try_for_an_hour_begins_anew() {
    let mut failing = Failing::default();
    let mut now = NOW;
    for piece in ["a", "b", "c"] {
        failing.failed(Failed::new(Stage::Questions, piece), &damaged(), now);
    }
    now += 60 * MINUTE;
    assert_eq!(failing.broken(Stage::Questions, now), Some("outbox.test.damaged"), "it was due a minute after NOW");
    now += MINUTE;
    assert_eq!(failing.broken(Stage::Questions, now), None, "nothing fails, so nobody has to look");
    failing.failed(Failed::new(Stage::Questions, "d"), &damaged(), now);
    assert_eq!((failing.broken(Stage::Questions, now), failing.stage_waits(Stage::Questions, now)), (None, false));
}

#[test]
fn a_service_that_does_not_answer_is_no_broken_stage() {
    let mut failing = Failing::default();
    for _ in 0..5 {
        let fate = failing.failed(Failed::turn(Stage::Search), &DeliveryProblem::Transport.error(), NOW);
        assert!(!fate.is_given_up());
    }
    assert_eq!(failing.broken(Stage::Search, NOW), None);
    assert!(failing.waits(Stage::Search, Stage::Search.word(), NOW), "it rests all the same");
}

#[test]
fn only_the_last_ones_that_were_given_up_are_named_and_all_are_counted() {
    let mut failing = Failing::default();
    let over = MAX_NAMED + 3;
    for piece in 0..over {
        // Different reasons, so that the stage isn't broken.
        let error = if piece % 2 == 0 { damaged() } else { other() };
        let name = format!("{piece:03}");
        let failed = Failed { is_final: true, ..Failed::new(Stage::Delivery, &name) };
        assert!(failing.failed(failed, &error, NOW + piece as i64).is_given_up());
    }
    let named = failing.given_up_today(Stage::Delivery, NOW).map(|(piece, _)| piece.to_owned()).collect::<Vec<_>>();
    assert_eq!((named.len(), named[0].as_str(), named[MAX_NAMED - 1].as_str()), (MAX_NAMED, "003", "066"));
    assert_eq!(failing.given_up_in_all(Stage::Delivery), over as u64);
    assert_eq!(failing.given_up_today(Stage::Delivery, NOW + 25 * 60 * MINUTE).count(), 0, "it was yesterday");
}

#[test]
fn what_waits_for_a_service_or_for_room_is_no_fault_of_the_piece() {
    let throttled = HttpFailure::Throttled { retry_after_seconds: None };
    let throttled = DeliveryProblem::Storage.error().with_class(FailureClass::Http(throttled));
    for error in [
        DeliveryProblem::Transport.error(),
        OutboxProblem::CapturesFull.error(),
        OutboxProblem::BytesFull.error(),
        throttled,
        DeliveryProblem::Fenced.error(),
        OutboxProblem::SourceUnconfirmed.error(),
    ] {
        assert!(!is_its_own(&error), "{error:?}");
    }
    let own = [damaged(), DeliveryProblem::Integrity.error(), CollectionStop::InvalidPage.error()];
    assert!(own.iter().all(is_its_own));
}

#[test]
fn the_list_outlives_a_restart_and_a_damaged_one_begins_anew() {
    let shared = SharedFailing::default();
    shared.lock().failed(Failed::new(Stage::Hours, "a"), &damaged(), NOW);
    let restarted = SharedFailing::from_json(&shared.to_json());
    assert_eq!(*restarted.lock(), *shared.lock());
    assert!(restarted.lock().waits(Stage::Hours, "a", NOW));
    assert_eq!(*SharedFailing::from_json("{\"hours\":7}").lock(), Failing::default());
}

#[test]
fn a_failure_is_named_by_its_place_in_the_code_or_by_its_kind() {
    assert_eq!(rule_of(&damaged()), "outbox.test.damaged");
    let bare = OutboxProblem::Integrity.error();
    assert_eq!(rule_of(&bare), format!("{:?}", bare.code));
}

/// Nobody can repair the code because a machine is slow, so the operator reads what helps.
#[test]
fn work_without_time_asks_for_a_faster_machine_and_never_for_a_report() {
    for out_of_time in [true, false] {
        let failed = |piece| Failed { out_of_time, ..Failed::new(Stage::Synthesis, piece) };
        let mut failing = Failing::default();
        let first = failing.failed(failed("a"), &damaged(), NOW);
        let rests = FailedWork::new(failed("a"), &damaged(), first.is_given_up()).sentence();
        let given_up = FailedWork::new(failed("a"), &damaged(), true).sentence();
        failing.failed(failed("b"), &damaged(), NOW);
        failing.failed(failed("c"), &damaged(), NOW);
        // What was saved says the same after a restart.
        let failing: Failing = serde_json::from_str(&serde_json::to_string(&failing).unwrap()).unwrap();
        let stages = stages(&[failing], NOW);
        let broken = stages.iter().find(|failed| failed.broken.is_some()).unwrap();
        assert_eq!(broken.out_of_time, out_of_time);
        for text in [sentence(broken).unwrap(), given_up] {
            assert!(text.contains("`synthesis`"), "{text}");
            assert_eq!(text.contains("more CPU") && text.contains("fewer databases"), out_of_time, "{text}");
            assert_eq!(text.contains("report this rule"), !out_of_time, "{text}");
        }
        assert!(rests.contains("tried again") && !rests.contains("report"), "{rests}");
    }
}

/// Somebody wrote an address with its password where the name belongs, and a line break, an escape sequence and a mark that
/// turns the reading direction around.
#[test]
fn a_sentence_shows_the_name_of_a_connection_without_its_password_and_on_one_line() {
    let name = "orders\n\u{1b}[2J\u{202e} postgres://app:hunter2@db.example/orders";
    let failed = |piece| {
        let failed = Failed { read_at: Some("2026-01-01T00:00:00+00:00"), ..Failed::new(Stage::Analysis, piece) };
        failed.of(name)
    };
    let mut failing = Failing::default();
    failing.failed(failed("a-sample"), &damaged(), NOW);
    let of_the_stage = stages(&[failing], NOW).into_iter().find(|stage| stage.example.is_some()).unwrap();
    let in_the_log = [false, true].map(|given_up| FailedWork::new(failed("a-sample"), &damaged(), given_up));
    for text in [sentence(&of_the_stage).unwrap(), in_the_log[0].sentence(), in_the_log[1].sentence()] {
        assert!(text.contains(&format!("a-sample ({}, 2026-01-01T00:00:00+00:00)", name_text(name))), "{text}");
        assert!(text.contains("orders") && text.contains("db.example"), "somebody has to recognize it: {text}");
        assert!(!text.contains("hunter2") && !text.contains(['\n', '\u{1b}', '\u{202e}']), "{text:?}");
    }
    // Whoever reads JSON looks the connection up by its exact name.
    let connection = of_the_stage.example.and_then(|example| example.connection);
    assert_eq!((connection.as_deref(), in_the_log[0].connection.as_deref()), (Some(name), Some(name)));
}

#[test]
fn the_docs_name_each_stage_and_after_how_many_tries_a_piece_is_given_up() {
    let docs = include_str!("../../../../docs/collector.md");
    let (_, table) = docs.split_once("| Stage | One piece | Given up after |\n|---|---|---|\n").unwrap();
    let rows = table.lines().map_while(|line| line.strip_prefix("| `")).map(|row| {
        let (stage, rest) = row.split_once('`').unwrap();
        let tries = rest.rsplit(" | ").next().unwrap().split_once(" tries.").map(|(tries, _)| tries.parse().unwrap());
        (stage, tries)
    });
    let stages = Stage::ALL.iter().map(|stage| (stage.word(), stage.tries()));
    assert_eq!(rows.collect::<Vec<_>>(), stages.collect::<Vec<_>>());
}

#[test]
fn each_stage_has_one_word_which_is_also_its_saved_name() {
    for stage in Stage::ALL {
        assert_eq!(serde_json::to_string(stage).unwrap(), format!("\"{}\"", stage.word()));
    }
}
