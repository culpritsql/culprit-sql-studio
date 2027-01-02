use super::*;
use crate::query_family::recorded::TEXT_RULES;
use culprit_model::{
    NativeQueryIdentity, UtcInstant, WaitClass,
    ledger::TextRules,
    workload::{family::StatementId, share::WorkMeasure},
};
use culprit_protocol::diagnostic_revision::{EndedStatement, StatementPause};

fn work(measure: HeavyMeasure, own: u32, whole: u32, highest_before: u32) -> HeavyWork {
    HeavyWork {
        measure,
        own,
        whole,
        extent: WorkExtent::Exact,
        highest_before,
        hours_read: 20,
        last: None,
        is_unusual: true,
    }
}

fn opened(work: Vec<HeavyWork>) -> HeavyStatement {
    HeavyStatement {
        statement: StatementId::HashOnly { hash: "0A".into(), schema: None },
        text_rules: TEXT_RULES,
        hour: UtcInstant::parse("2030-05-06T04:00:00Z").unwrap(),
        so_far: None,
        queries: vec![NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() }],
        work,
    }
}

/// An incident with a sentence that doesn't fit its recipe is refused.
fn english(message: &Message) -> String {
    let said = message.render();
    assert!(message.matches_rendering(&said), "{message:?}");
    said
}

#[test]
fn it_says_the_share_with_both_times_and_what_was_normal() {
    let locks = HeavyMeasure::Wait { class: WaitClass::Lock };
    let opened = opened(vec![work(locks, 900, 1_000, 60), work(HeavyMeasure::Elapsed, 1_200, 4_000, 0)]);
    assert_eq!(english(&title(&opened).unwrap()), "One statement had 90% of all recorded lock waits in an hour");
    let said: Vec<_> = details(&opened).iter().map(english).collect();
    let [locks, before, elapsed, new] = said.as_slice() else { panic!("{said:#?}") };
    for part in ["2030-05-06", "90% of all recorded lock waits", "(15 min of 17 min)"] {
        assert!(locks.contains(part), "{part}: {locks}");
    }
    assert_eq!(before, "In the hours before, it had at most 1 min in one hour. Culprit read 20 of these hours.");
    assert!(elapsed.contains("30% of all recorded run time"), "{elapsed}");
    assert_eq!(new, "In the 20 hours before that Culprit read, it had almost none of this.");
}

#[test]
fn an_incident_says_that_a_part_of_its_hour_is_lost() {
    let mut opened = opened(vec![work(HeavyMeasure::Elapsed, 900, 1_000, 60)]);
    let said = |opened: &HeavyStatement| details(opened).iter().map(english).collect::<Vec<_>>();
    let part = "A part of this hour wasn't recorded. The statement needed at least this much, and its share is one of the \
                recorded part.";
    assert!(!said(&opened).iter().any(|said| said == part));
    opened.work[0].extent = WorkExtent::AtLeast;
    assert_eq!(said(&opened).last().unwrap(), part);
}

#[test]
fn work_that_came_back_names_the_last_time() {
    let mut opened =
        opened(vec![work(HeavyMeasure::Elapsed, 900, 1_000, 0), work(HeavyMeasure::Elapsed, 900, 1_000, 60)]);
    opened.work[1].last = Some(UtcInstant::parse("2030-04-26T11:00:00Z").unwrap());
    let said: Vec<_> = details(&opened).iter().map(english).collect();
    assert_eq!(said.len(), 5);
    assert!(said[4].starts_with("It last had about as much in the hour that started at 2030-04-26"), "{}", said[4]);
}

#[test]
fn an_incident_that_came_back_says_when_it_was_over_and_names_the_one_before() {
    let at = |time| UtcInstant::parse(time).unwrap();
    let pause = |from, until| StatementPause { from: at(from), until: at(until) };
    let earlier = EndedStatement {
        id: "incident".into(),
        scope: "scope".into(),
        statement: StatementId::HashOnly { hash: "0A".into(), schema: None },
        last_seen_at: at("2030-05-01T10:00:00Z"),
    };
    let pauses = vec![
        pause("2030-05-06T05:00:00Z", "2030-05-06T09:00:00Z"),
        pause("2030-05-06T11:00:00Z", "2030-05-06T17:00:00Z"),
    ];
    let said: Vec<_> = came_back(&StatementRecurrence { times: 2, pauses, earlier: Some(earlier.clone()) })
        .iter()
        .map(english)
        .collect();
    let [back, before] = said.as_slice() else { panic!("{said:#?}") };
    for part in ["It was over from 2030-05-06", "11:00", "17:00", "Pauses so far: 2."] {
        assert!(back.contains(part), "{part}: {back}");
    }
    assert!(before.starts_with("An earlier incident of this statement was last seen at 2030-05-01"), "{before}");
    let new = came_back(&StatementRecurrence { times: 0, pauses: vec![], earlier: Some(earlier) });
    assert_eq!(new.iter().map(english).collect::<Vec<_>>(), [before.as_str()]);
}

#[test]
fn it_says_since_when_its_level_is_the_normal_one_and_what_ends_it() {
    let at = |time| UtcInstant::parse(time).unwrap();
    let started = at("2030-05-06T04:00:00Z");
    let opened = opened(vec![work(HeavyMeasure::Elapsed, 900, 1_000, 60)]);
    // Seen last in the hour before midnight of the tenth day after it.
    assert_eq!(normal_by_now(&opened, &started, &at("2030-05-17T00:00:00Z")), None);
    let said = english(&normal_by_now(&opened, &started, &at("2030-05-17T01:00:00Z")).unwrap());
    assert!(said.starts_with("It has needed a large part of the hours since 2030-05-06"), "{said}");
    assert!(said.ends_with("until the statement needs much less for 3 hours."), "{said}");
}

#[test]
fn it_says_when_it_was_over() {
    let at = |time| UtcInstant::parse(time).unwrap();
    let opened = opened(vec![work(HeavyMeasure::Elapsed, 900, 1_000, 60)]);
    let said = english(&over(&opened, &at("2030-05-06T05:00:00Z"), &at("2030-05-06T08:00:00Z")));
    assert!(said.starts_with("It's over. From 2030-05-06") && said.contains("08:00"), "{said}");
}

#[test]
fn the_advice_fits_the_largest_share() {
    let locks = opened(vec![work(HeavyMeasure::Wait { class: WaitClass::Lock }, 900, 1_000, 60)]);
    let time = opened(vec![work(HeavyMeasure::Elapsed, 900, 1_000, 60)]);
    assert!(english(&next_step(&locks).unwrap()).contains("which statements change the same rows"));
    assert!(english(&next_step(&time).unwrap()).contains("time of one run"));
    let said = explanation(&time);
    assert_eq!((said.victim_summary, said.action), (title(&time), next_step(&time)));
    let observed: Vec<_> = details(&time).into_iter().map(|said| (DerivedClaimKind::Observed, said)).collect();
    assert!(said.claims == observed && said.verify.is_some());
    assert!(said.participants.is_empty(), "its rows name the statement");
}

#[test]
fn an_incident_of_a_restored_database_says_why_it_cannot_go_on() {
    let said = english(&replaced(&UtcInstant::parse("2030-05-06T04:00:00Z").unwrap()));
    assert!(said.starts_with("The database was restored or created again before 2030-05-06"), "{said}");
    assert!(said.ends_with("Its queries have new IDs since then, so this incident can't go on."), "{said}");
}

fn read(until: &str, seconds: u32) -> Option<ReadPart> {
    let at = |time: &str| UtcInstant::parse(&format!("2030-05-06T{time}:00Z")).unwrap();
    Some(ReadPart { from: at("04:00"), until: at(until), seconds })
}

#[test]
fn an_incident_of_a_running_hour_says_what_was_counted_and_until_when() {
    let locks = work(HeavyMeasure::Wait { class: WaitClass::Lock }, 360, 1_000, 60);
    let opened = HeavyStatement { so_far: read("04:20", 1_200), ..opened(vec![locks]) };
    let said = |opened: &HeavyStatement| details(opened).iter().map(english).collect::<Vec<_>>();
    assert_eq!(english(&title(&opened).unwrap()), "One statement had 36% of all recorded lock waits within 20 minutes");
    let [hour, _, so_far] = &said(&opened)[..] else { panic!("{:#?}", said(&opened)) };
    assert!(hour.contains("it had 36% of all recorded lock waits so far (6"), "{hour}");
    assert!(so_far.starts_with("The hour wasn't over yet.") && so_far.contains("04:20"), "{so_far}");
    let with_gap = said(&HeavyStatement { so_far: read("04:20", 900), ..opened });
    assert_eq!(with_gap.len(), 4);
    assert!(with_gap[3].starts_with("Culprit couldn't read some of the minutes in between"), "{}", with_gap[3]);
}

#[test]
fn the_final_share_is_said_also_if_it_is_too_small_for_an_incident() {
    let said =
        |own, whole| whole_hour(&[work(HeavyMeasure::Elapsed, own, whole, 60)]).iter().map(english).collect::<Vec<_>>();
    let large = said(1_000, 4_000);
    assert_eq!(large.len(), 1);
    assert!(large[0].starts_with("When this hour was over, it had 25% of all recorded run time"), "{}", large[0]);
    let small = said(400, 4_000);
    assert!(small[0].contains("10% of all recorded run time"), "{}", small[0]);
    assert!(small[1].starts_with("That's less than 25%") && small[1].contains("still an incident"), "{}", small[1]);
    assert!(whole_hour(&[]).is_empty());
}

/// The ledger says how much of an hour is too much with the numbers of the kind. So two kinds can't look at the same.
#[test]
fn no_two_kinds_look_at_the_same_and_the_ledger_has_the_hours_that_each_compares() {
    let looked_at: Vec<_> = measures().map(LedgerMeasure::from).collect();
    for (index, measure) in looked_at.iter().enumerate() {
        assert!(!looked_at[..index].contains(measure), "two kinds look at {measure:?}");
    }
    let waits = |class| LedgerMeasure::Work(WorkMeasure::Wait { class });
    let expected =
        WaitClass::ALL.iter().map(|&class| (waits(class), !matches!(class, WaitClass::Cpu | WaitClass::Other)));
    let time_and_failures = [LedgerMeasure::Work(WorkMeasure::Elapsed), LedgerMeasure::Failures].map(|one| (one, true));
    for (measure, opens) in expected.chain(time_and_failures) {
        assert_eq!(can_open(measure), opens, "{measure:?}");
    }
    for kind in HourIncident::all() {
        assert!(kind.limit.compared_hours <= HeavyHour::LIMIT.compared_hours, "{:?}", kind.trigger);
    }
}

#[test]
fn an_incident_is_about_one_kind_of_trouble() {
    let [time, locks, failures] =
        [HeavyMeasure::Elapsed, HeavyMeasure::Wait { class: WaitClass::Lock }, HeavyMeasure::FailedRuns]
            .map(|measure| work(measure, 900, 1_000, 60));
    assert!(is_valid(&opened(vec![time.clone(), locks])) && is_valid(&opened(vec![failures.clone()])));
    assert!(!is_valid(&opened(vec![time.clone(), failures.clone()])));
    assert!(!is_valid(&opened(vec![])));
    let [slow, failing] = [time, failures].map(|work| opened(vec![work]));
    assert!(is_same_trouble(&slow, &slow) && !is_same_trouble(&slow, &failing));
    let other_rules = TextRules { comparison: TEXT_RULES.comparison + 1, ..TEXT_RULES };
    let named_by_others = HeavyStatement { text_rules: other_rules, ..slow.clone() };
    assert!(!is_same_trouble(&slow, &named_by_others), "the same ID can be another statement there");
}

/// One that belongs to no kind opens nothing, so its owner has to say why. It would be told as time.
#[test]
fn every_measure_belongs_to_one_kind_or_no_incident_tells_of_it() {
    // It's in the run time already, or it doesn't say what the statement waited for.
    let left_out = [WaitClass::Cpu, WaitClass::Other].map(|class| HeavyMeasure::Wait { class });
    // It has the name of the work that it is, so a new one is tried without a list of them.
    let named = |work: WorkMeasure| {
        let measure = serde_json::from_value::<HeavyMeasure>(serde_json::to_value(work).unwrap()).ok()?;
        assert_eq!(measure.work(), Some(work));
        Some(measure)
    };
    let all: Vec<_> = WorkMeasure::all().filter_map(named).chain([HeavyMeasure::FailedRuns]).collect();
    assert!(all.contains(&HeavyMeasure::Elapsed), "{all:?}");
    for measure in all {
        let expected = usize::from(!left_out.contains(&measure));
        assert_eq!(measures().filter(|one| *one == measure).count(), expected, "{measure:?}");
        assert_eq!(is_valid(&opened(vec![work(measure, 900, 1_000, 60)])), expected == 1, "{measure:?}");
    }
}
