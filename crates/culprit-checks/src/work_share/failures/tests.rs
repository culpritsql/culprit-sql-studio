use super::super::incident;
use crate::query_family::recorded::TEXT_RULES;
use culprit_model::{
    NativeQueryIdentity, UtcInstant,
    i18n::Message,
    workload::{
        family::{StatementId, WorkExtent},
        heavy::{HeavyMeasure, HeavyStatement, HeavyWork, ReadPart},
    },
};

fn at(time: &str) -> UtcInstant {
    UtcInstant::parse(time).unwrap()
}

fn failed(own: u32, whole: u32, highest_before: u32) -> HeavyWork {
    HeavyWork {
        measure: HeavyMeasure::FailedRuns,
        own,
        whole,
        extent: WorkExtent::Exact,
        highest_before,
        hours_read: 20,
        last: None,
        is_unusual: true,
    }
}

fn opened(work: HeavyWork) -> HeavyStatement {
    HeavyStatement {
        statement: StatementId::HashOnly { hash: "0A".into(), schema: None },
        text_rules: TEXT_RULES,
        hour: at("2030-05-06T04:00:00Z"),
        so_far: None,
        queries: vec![NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() }],
        work: vec![work],
    }
}

/// An incident with a sentence that doesn't fit its recipe is refused.
fn english(said: impl IntoIterator<Item = Message>) -> Vec<String> {
    let checked = said.into_iter().map(|message| {
        let said = message.render();
        assert!(message.matches_rendering(&said), "{message:?}");
        said
    });
    checked.collect()
}

#[test]
fn it_counts_the_failed_runs_and_says_what_was_normal() {
    let of = opened(failed(40, 1_000, 3));
    assert_eq!(english(incident::title(&of)), ["One statement failed in 40 of its 1.0K runs in an hour"]);
    let [hour, before] = &english(incident::details(&of))[..] else { panic!("two sentences") };
    assert!(hour.contains("2030-05-06") && hour.ends_with("40 of its 1.0K runs failed (4%)."), "{hour}");
    let expected = "In the hours before, at most 3 of its runs failed in one hour. Culprit read 20 of these hours.";
    assert_eq!(before, expected);
    let new = english(incident::details(&opened(failed(40, 1_000, 0))));
    assert_eq!(new[1], "In the 20 hours before that Culprit read, none of its runs failed.");
}

/// Whoever held a lock can be why they failed, and the counts of a query history don't have the error that says so.
#[test]
fn counted_failures_say_that_their_errors_are_missing() {
    let unknown = [culprit_model::message!("view.case.limit.failed_without_error")];
    assert_eq!(incident::explanation(&opened(failed(40, 1_000, 3))).limitations, unknown);
    let slow = HeavyWork { measure: HeavyMeasure::Elapsed, ..failed(400, 1_000, 3) };
    assert_eq!(incident::explanation(&opened(slow)).limitations, []);
}

#[test]
fn a_running_or_partly_lost_hour_says_so() {
    let part = ReadPart { from: at("2030-05-06T04:00:00Z"), until: at("2030-05-06T04:20:00Z"), seconds: 1_200 };
    let running = HeavyStatement { so_far: Some(part), ..opened(failed(6, 200, 0)) };
    let title = english(incident::title(&running));
    assert_eq!(title, ["One statement failed in 6 of its 200 runs within 20 minutes"]);
    let [hour, _, so_far] = &english(incident::details(&running))[..] else { panic!("three sentences") };
    assert!(hour.ends_with("6 of its 200 runs had failed so far (3%)."), "{hour}");
    assert!(so_far.starts_with("The hour wasn't over yet."), "{so_far}");
    let lost = opened(HeavyWork { extent: WorkExtent::AtLeast, ..failed(6, 200, 0) });
    let said = english(incident::details(&lost));
    assert!(said[2].starts_with("A part of this hour wasn't recorded. At least this many runs failed"), "{}", said[2]);
}

#[test]
fn the_final_number_is_said_also_if_it_is_too_small_for_an_incident() {
    let large = english(incident::whole_hour(&[failed(10, 1_000, 0)]));
    let [whole] = &large[..] else { panic!("{large:?}") };
    assert_eq!(whole, "When this hour was over, 10 of its 1.0K runs had failed (1%).");
    let small = english(incident::whole_hour(&[failed(9, 1_000, 0)]));
    assert!(small[1].starts_with("That's less than 1%") && small[1].contains("still an incident"), "{}", small[1]);
}

#[test]
fn it_says_what_ends_it_and_what_to_do() {
    let of = opened(failed(40, 1_000, 3));
    let (started, seen) = (at("2030-05-06T04:00:00Z"), at("2030-05-17T01:00:00Z"));
    let normal = english(incident::normal_by_now(&of, &started, &seen));
    assert!(normal[0].starts_with("It has failed this often since 2030-05-06"), "{}", normal[0]);
    assert!(normal[0].ends_with("until it fails much less often for 3 hours."), "{}", normal[0]);
    let over = english([incident::over(&of, &started, &seen)]);
    assert!(over[0].ends_with("few or none of its runs failed."), "{}", over[0]);
    let next = english(incident::next_step(&of));
    assert!(next[0].starts_with("Find out what ended these runs."), "{}", next[0]);
}
