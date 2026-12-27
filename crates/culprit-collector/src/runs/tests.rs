use super::*;
use culprit_model::{Error, ErrorCode, error_detail::DeliveryProblem, locate_error};

const NOW: i64 = 1_700_000_000_000;
const MINUTE: i64 = 60_000;

fn reason(runs: &Runs) -> Option<EndReason> {
    runs.last_end().map(|end| end.reason)
}

#[test]
fn a_run_that_never_said_why_it_ended_was_killed_or_never_began() {
    let mut runs = Runs::default();
    runs.starts(NOW);
    assert_eq!(runs.last_end(), None, "nobody knows of a run before the first one");
    runs.starts(NOW);
    assert_eq!((runs.starts_within_an_hour(NOW), runs.last_end()), (1, None), "another try of the same start");
    runs.starts(NOW + 1);
    assert_eq!((runs.starts_within_an_hour(NOW), reason(&runs)), (2, Some(EndReason::StartUnfinished)));
    runs.runs();
    runs.starts(NOW + 2);
    assert_eq!(reason(&runs), Some(EndReason::Unknown));
    runs.runs();
    runs.ends(End::of(&Ok::<_, Ended>(())));
    runs.starts(NOW + 3);
    assert_eq!(reason(&runs), Some(EndReason::Stopped));
}

#[test]
fn the_next_start_names_the_place_where_the_last_one_failed() {
    let failed = |rule: Option<&str>| End { reason: EndReason::StartUnfinished, rule: rule.map(str::to_owned) };
    let mut runs = Runs::default();
    runs.start_failed(&locate_error!(Error::invalid("no"), "runs.test.early"));
    assert_eq!(runs, Runs::default(), "nothing has started yet");
    runs.starts(NOW);
    runs.start_failed(&locate_error!(Error::invalid("no"), "runs.test.first"));
    runs.starts(NOW);
    runs.start_failed(&locate_error!(Error::invalid("no"), "runs.test.second"));
    runs.starts(NOW + 1);
    assert_eq!(runs.last_end(), Some(&failed(Some("runs.test.second"))), "the last try counts");
    runs.starts(NOW + 2);
    assert_eq!(runs.last_end(), Some(&failed(None)), "this one was stopped or killed");
    runs.start_failed(&locate_error!(Error::invalid("no"), "runs.test.third"));
    runs.runs();
    runs.starts(NOW + 3);
    assert_eq!(reason(&runs), Some(EndReason::Unknown), "it got further after all");
}

#[test]
fn an_end_names_its_reason_and_its_place_in_the_code() {
    let end = |ended| End::of(&Err::<(), _>(ended));
    let lost = || locate_error!(DeliveryProblem::Fenced.error(), "runs.test.lost");
    let other = || locate_error!(Error::new(ErrorCode::Internal, "no"), "runs.test.other");
    for (ended, reason, rule) in [
        (Ended::at_start(lost()), EndReason::OwnerLost, "runs.test.lost"),
        (Ended::unrecorded(other()), EndReason::JournalBroken, "runs.test.other"),
        (Ended::unconfirmed(other()), EndReason::WorkUnconfirmed, "runs.test.other"),
        (Ended::at_start(other()), EndReason::StartUnfinished, "runs.test.other"),
    ] {
        assert_eq!(end(ended), End { reason, rule: Some(rule.into()) });
    }
}

#[test]
fn four_starts_within_an_hour_are_too_many() {
    let mut runs = Runs::default();
    for start in 0..3 {
        runs.starts(NOW + start * 10 * MINUTE);
        runs.runs();
    }
    let last = NOW + 59 * MINUTE;
    assert_eq!(runs.starts_too_often(last), None);
    runs.starts(last);
    assert_eq!(runs.starts_too_often(last), Some(4));
    assert_eq!(runs.starts_too_often(NOW + 60 * MINUTE), None, "the first one is an hour old");
    assert_eq!(runs.starts_within_an_hour(NOW + 60 * MINUTE), 3);
    assert_eq!(runs.starts_within_an_hour(last + 60 * MINUTE), 0);
}

#[test]
fn a_loop_of_starts_keeps_the_list_small_and_a_restart_reads_it() {
    let mut runs = Runs::default();
    for start in 0..MAX_STARTS as i64 + 5 {
        runs.starts(NOW + start * 1_000);
    }
    assert_eq!((runs.starts_ms.len(), runs.starts_ms[0]), (MAX_STARTS, NOW + 5_000));
    let saved = serde_json::to_string(&runs).unwrap();
    assert_eq!(serde_json::from_str::<Runs>(&saved).unwrap(), runs);
}

#[test]
fn the_docs_name_each_end() {
    let docs = include_str!("../../../../docs/collector.md");
    let (_, table) = docs.split_once("the run before this one ended:\n\n| Reason | Meaning |\n|---|---|\n").unwrap();
    let named = table.lines().map_while(|line| line.strip_prefix("| `")?.split_once('`')).map(|(reason, _)| reason);
    assert_eq!(named.collect::<Vec<_>>(), EndReason::ALL.map(EndReason::word));
}

#[test]
fn each_reason_has_one_word_which_is_also_its_saved_name() {
    for reason in EndReason::ALL {
        assert_eq!(serde_json::to_string(&reason).unwrap(), format!("\"{}\"", reason.word()));
    }
}
