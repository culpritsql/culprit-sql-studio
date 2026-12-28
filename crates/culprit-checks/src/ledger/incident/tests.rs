use super::{super::tests::*, *};
use crate::ledger::HEAVY_HOUR_MS;
use culprit_model::{
    NativeQueryIdentity, WaitClass,
    cause::CauseSubject,
    derived_diagnosis::CollectedQueryPopulation,
    ledger::{Covered, LedgerKey, TextRules},
    workload::{
        family::WorkExtent,
        heavy::{FinishedHour, HeavyMeasure},
    },
};

const WAIT: HeavyMeasure = HeavyMeasure::Wait { class: WaitClass::Lock };

fn heavy(hour: i64, measure: HeavyMeasure, is_unusual: bool) -> HeavyStatement {
    HeavyStatement {
        statement: with_text("SELECT 1"),
        text_rules: TEXT_RULES,
        hour: UtcHour(hour).start().unwrap(),
        so_far: None,
        queries: vec![NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() }],
        work: vec![HeavyWork {
            measure,
            own: 400,
            whole: 400,
            extent: WorkExtent::Exact,
            highest_before: 0,
            hours_read: 24,
            last: None,
            is_unusual,
        }],
    }
}

/// The statement needed nothing in these hours.
fn quiet(hours: impl IntoIterator<Item = i64>) -> Ledger {
    let whole = LedgerKey { subject: CauseSubject::Database, by: None, measure: WAIT.into() };
    let quiet = |hour| at(hour, page(1, Covered::whole(), &[(whole.clone(), sum(HEAVY_HOUR_MS))]));
    Ledger::of(hours.into_iter().map(quiet), hours_to_follow(UtcHour(104)))
}

fn read(hour: i64, heavy: &[HeavyStatement]) -> RecordedHour {
    let [hour, until] = [UtcHour(hour).start(), UtcHour(hour).end()].map(Option::unwrap);
    let history = CollectedQueryPopulation::Unpartitioned;
    RecordedHour { heavy: heavy.to_vec(), ..RecordedHour::new(history, hour, until) }
}

/// The incident opened or came back in the hour `since`, and was last seen when that was over.
fn after_since(opened: &HeavyStatement, since: i64, hour: &RecordedHour, ledger: &Ledger) -> AfterHour {
    let [since, last_seen_at] = [since, since + 1].map(|hour| UtcHour(hour).start().unwrap());
    after_hour(OpenIncident { opened, since: &since, last_seen_at: &last_seen_at }, hour, ledger)
}

fn after(opened: &HeavyStatement, hour: i64, now: &[HeavyStatement], ledger: &Ledger) -> AfterHour {
    after_since(opened, 100, &read(hour, now), ledger)
}

/// So many minutes after the hour began.
fn time(hour: i64, minutes: i64) -> UtcInstant {
    let covered = Covered::part(0, minutes as u16 * 60).unwrap();
    covered.part_of(UtcHour(hour)).unwrap().until
}

/// The first minutes of the hour.
fn so_far(minutes: i64, heavy: HeavyStatement) -> HeavyStatement {
    let part = Covered::part(0, minutes as u16 * 60).unwrap().part_of(UtcHour::containing(&heavy.hour));
    HeavyStatement { so_far: part, ..heavy }
}

#[test]
fn only_work_that_is_not_normal_opens_an_incident() {
    let mut both = heavy(100, WAIT, true);
    both.work.push(HeavyWork { measure: HeavyMeasure::Elapsed, is_unusual: false, ..both.work[0].clone() });
    assert_eq!(opening(&both, &quiet([])), Some(heavy(100, WAIT, true)));
    assert_eq!(opening(&heavy(100, WAIT, false), &quiet([])), None);
}

#[test]
fn an_old_hour_opens_no_incident_that_is_already_over() {
    let old = heavy(100, WAIT, true);
    assert_eq!(opening(&old, &quiet([101, 102])), Some(old.clone()));
    assert_eq!(opening(&old, &quiet([101, 102, 103])), None);
    // What came before it says nothing about how it went on.
    assert_eq!(opening(&old, &quiet([97, 98, 99, 100])), Some(old.clone()));
}

#[test]
fn it_goes_on_while_the_statement_needs_as_much_of_the_same() {
    let opened = heavy(100, WAIT, true);
    let still = [heavy(101, WAIT, false)];
    assert_eq!(after(&opened, 101, &still, &quiet([])), AfterHour::GoesOn);
    // The same hour was captured again, because the text of the statement had not been read yet the first time.
    assert_eq!(after(&opened, 100, &[heavy(100, WAIT, true)], &quiet([])), AfterHour::GoesOn);
    // An earlier hour, another kind of work and another statement say nothing about it.
    assert_eq!(after(&opened, 99, &[heavy(99, WAIT, true)], &quiet([])), AfterHour::Undecided);
    assert_eq!(after(&opened, 101, &[heavy(101, HeavyMeasure::Elapsed, true)], &quiet([])), AfterHour::Undecided);
    let other = HeavyStatement { statement: with_text("SELECT 2"), ..still[0].clone() };
    assert_eq!(after(&opened, 101, &[other], &quiet([])), AfterHour::Undecided);
}

#[test]
fn it_is_over_after_three_quiet_hours_that_were_read() {
    let opened = heavy(100, WAIT, true);
    assert_eq!(after(&opened, 102, &[], &quiet([101, 102])), AfterHour::Undecided);
    assert_eq!(
        after(&opened, 103, &[], &quiet([101, 102, 103])),
        AfterHour::Over { quiet: UtcHour(101)..UtcHour(104) }
    );
    assert_eq!(after(&opened, 104, &[], &quiet([101, 102])), AfterHour::Undecided);
    // The hours before it was opened don't count.
    assert_eq!(after(&opened, 101, &[], &quiet([98, 99, 100, 101])), AfterHour::Undecided);
}

#[test]
fn a_review_needs_three_distinct_complete_hours_from_one_history() {
    let opened = heavy(100, HeavyMeasure::FailedRuns, true);
    let known = |hour| at(hour, page(1, Covered::whole(), &[]));
    let review = |last| {
        let pages = [known(101), known(102), last];
        after(&opened, 103, &[], &Ledger::of(pages, hours_to_follow(UtcHour(103))))
    };
    assert_eq!(review(known(103)), AfterHour::Inconclusive);
    assert_eq!(review(known(102)), AfterHour::Undecided);
    let mut skipped = known(103);
    skipped.skipped = true;
    assert_eq!(review(skipped), AfterHour::Undecided);
    let mut another = known(103);
    another.source = "another".into();
    assert_eq!(review(another), AfterHour::Undecided);
    assert_eq!(review(at(103, page(1, part(0, 1800), &[]))), AfterHour::Undecided);
    let unfinished = RecordedHour { until: time(103, 30), ..read(103, &[]) };
    assert_eq!(after_since(&opened, 100, &unfinished, &quiet(101..104)), AfterHour::Undecided);
}

/// The first capture of hour 101 said that it goes on. A later one had more of what the others did, so the share is small.
#[test]
fn an_hour_in_which_it_went_on_never_counts_as_quiet() {
    let opened = heavy(100, WAIT, true);
    let ledger = quiet([101, 102, 103, 104]);
    let after = |last_seen_at: UtcInstant, hour| {
        let incident = OpenIncident { opened: &opened, since: &opened.hour, last_seen_at: &last_seen_at };
        after_hour(incident, &read(hour, &[]), &ledger)
    };
    for last_seen_at in [time(101, 20), UtcHour(102).start().unwrap()] {
        assert_eq!(after(last_seen_at.clone(), 103), AfterHour::Undecided);
        assert_eq!(after(last_seen_at, 104), AfterHour::Over { quiet: UtcHour(102)..UtcHour(105) });
    }
}

#[test]
fn with_other_rules_for_texts_nobody_can_follow_it() {
    let rules = TextRules { comparison: TEXT_RULES.comparison + 1, ..TEXT_RULES };
    let opened = HeavyStatement { text_rules: rules, ..heavy(100, WAIT, true) };
    assert_eq!(after(&opened, 103, &[heavy(103, WAIT, true)], &quiet([101, 102, 103])), AfterHour::Lost);
    assert!(!comes_back(&opened, UtcHour(103), &heavy(105, WAIT, true)));
}

#[test]
fn it_comes_back_within_a_day_after_the_first_quiet_hour() {
    let opened = heavy(100, WAIT, true);
    let is_back = |hour| comes_back(&opened, UtcHour(103), &heavy(hour, WAIT, true));
    assert!(!is_back(102) && !is_back(103), "that was before it was over");
    assert!(is_back(107) && is_back(127) && !is_back(128));
}

#[test]
fn only_the_same_work_of_the_same_statement_comes_back() {
    let opened = heavy(100, WAIT, true);
    let is_back = |now: &HeavyStatement| comes_back(&opened, UtcHour(103), now);
    let mut both = heavy(107, HeavyMeasure::Elapsed, true);
    assert!(!is_back(&both), "it's a problem of another kind");
    both.work.extend(heavy(107, WAIT, true).work);
    assert!(is_back(&both));
    assert!(!is_back(&HeavyStatement { statement: with_text("SELECT 2"), ..both }));
}

#[test]
fn a_pause_that_is_over_does_not_end_it_again() {
    let opened = heavy(100, WAIT, true);
    let ledger = quiet([101, 102, 103, 106]);
    let after = |started, hour| after_since(&opened, started, &read(hour, &[]), &ledger);
    assert_eq!(after(100, 106), AfterHour::Over { quiet: UtcHour(101)..UtcHour(104) });
    assert_eq!(after(105, 106), AfterHour::Undecided, "it came back in the hour before");
    let ledger = quiet([101, 102, 103, 106, 107, 108]);
    let over = after_since(&opened, 105, &read(108, &[]), &ledger);
    assert_eq!(over, AfterHour::Over { quiet: UtcHour(106)..UtcHour(109) });
}

#[test]
fn an_hour_that_goes_on_is_seen_once_and_again_at_its_end() {
    let opened = so_far(20, heavy(100, WAIT, true));
    let seen = |last_seen_at: UtcInstant, now: HeavyStatement| {
        let incident = OpenIncident { opened: &opened, since: &opened.hour, last_seen_at: &last_seen_at };
        after_hour(incident, &read(UtcHour::containing(&now.hour).0, &[now]), &quiet([]))
    };
    let start = |hour| UtcHour(hour).start().unwrap();
    // The hour that opened it. It was last seen 20 minutes after its start.
    assert_eq!(seen(time(100, 20), so_far(25, heavy(100, WAIT, true))), AfterHour::Known);
    assert_eq!(seen(time(100, 20), heavy(100, WAIT, true)), AfterHour::GoesOn, "it's over now");
    assert_eq!(seen(start(101), heavy(100, WAIT, true)), AfterHour::GoesOn, "the whole hour can have the text now");
    // The next one.
    assert_eq!(seen(start(101), so_far(5, heavy(101, WAIT, false))), AfterHour::GoesOn);
    assert_eq!(seen(time(101, 5), so_far(10, heavy(101, WAIT, false))), AfterHour::Known);
    assert_eq!(seen(time(101, 5), heavy(101, WAIT, false)), AfterHour::GoesOn);
}

#[test]
fn only_the_end_of_the_hour_that_opened_it_gives_the_final_numbers() {
    let opened = so_far(20, heavy(100, WAIT, true));
    let final_work = |measure| HeavyWork { whole: 4_000, ..heavy(100, measure, true).work.remove(0) };
    let ended = |change: fn(&mut RecordedHour)| {
        let HeavyStatement { statement, text_rules, .. } = opened.clone();
        let work = vec![final_work(WAIT), final_work(HeavyMeasure::Elapsed)];
        let mut read = RecordedHour { finished: vec![FinishedHour { statement, text_rules, work }], ..read(100, &[]) };
        change(&mut read);
        read
    };
    assert_eq!(whole_hour(&opened, &ended(|_| ())), [final_work(WAIT)], "it isn't about the run time");
    assert!(whole_hour(&opened, &ended(|read| read.hour = UtcHour(101).start().unwrap())).is_empty());
    assert!(whole_hour(&opened, &ended(|read| read.finished[0].statement = with_text("SELECT 2"))).is_empty());
    assert!(whole_hour(&opened, &ended(|read| read.finished[0].text_rules.comparison += 1)).is_empty());
    assert!(whole_hour(&heavy(100, WAIT, true), &ended(|_| ())).is_empty(), "it had all of the hour already");
}

#[test]
fn a_statement_that_is_heavy_on_several_servers_has_one_incident() {
    let now = heavy(100, HeavyMeasure::Elapsed, true);
    assert!(!is_known_beside(&now, []));
    // The other server can have opened it long ago.
    assert!(is_known_beside(&now, [&heavy(50, HeavyMeasure::Elapsed, true)]));
    let other_work = heavy(100, WAIT, true);
    let other_statement = HeavyStatement { statement: with_text("SELECT 2"), ..now.clone() };
    let other_rules =
        HeavyStatement { text_rules: TextRules { comparison: TEXT_RULES.comparison + 1, ..TEXT_RULES }, ..now.clone() };
    assert!(!is_known_beside(&now, [&other_work, &other_statement, &other_rules]));
    assert!(is_known_beside(&now, [&other_work, &now]));
}
