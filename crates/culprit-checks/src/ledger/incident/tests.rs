use super::{super::tests::*, *};
use crate::ledger::HEAVY_HOUR_MS;
use culprit_model::{
    NativeQueryIdentity, WaitClass,
    cause::CauseSubject,
    ledger::{Covered, LedgerKey, LedgerMeasure, TextRules},
    workload::share::WorkMeasure,
};

const WAIT: WorkMeasure = WorkMeasure::Wait { class: WaitClass::Lock };

fn heavy(hour: i64, measure: WorkMeasure, is_unusual: bool) -> HeavyStatement {
    HeavyStatement {
        statement: with_text("SELECT 1"),
        text_rules: TEXT_RULES,
        hour: UtcHour(hour).start().unwrap(),
        queries: vec![NativeQueryIdentity { query_id: "7".into(), qualifiers: Default::default() }],
        work: vec![HeavyWork {
            measure,
            own_seconds: 400,
            whole_seconds: 400,
            highest_before_seconds: 0,
            hours_read: 24,
            last: None,
            is_unusual,
        }],
    }
}

/// The statement needed nothing in these hours.
fn quiet(hours: impl IntoIterator<Item = i64>) -> Ledger {
    let whole = LedgerKey { subject: CauseSubject::Database, by: None, measure: LedgerMeasure::Work(WAIT) };
    let quiet = |hour| at(hour, page(1, Covered::whole(), &[(whole.clone(), sum(HEAVY_HOUR_MS))]));
    Ledger::of(hours.into_iter().map(quiet), hours_to_follow(UtcHour(104)))
}

fn after(opened: &HeavyStatement, hour: i64, now: &[HeavyStatement], ledger: &Ledger) -> AfterHour {
    after_hour(opened, UtcHour(hour), now, ledger)
}

#[test]
fn only_work_that_is_not_normal_opens_an_incident() {
    let mut both = heavy(100, WAIT, true);
    both.work.push(HeavyWork { measure: WorkMeasure::Elapsed, is_unusual: false, ..both.work[0].clone() });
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
    // The same hour again, another kind of work and another statement say nothing about it.
    assert_eq!(after(&opened, 100, &still, &quiet([])), AfterHour::Undecided);
    assert_eq!(after(&opened, 101, &[heavy(101, WorkMeasure::Elapsed, true)], &quiet([])), AfterHour::Undecided);
    let other = HeavyStatement { statement: with_text("SELECT 2"), ..still[0].clone() };
    assert_eq!(after(&opened, 101, &[other], &quiet([])), AfterHour::Undecided);
}

#[test]
fn it_is_over_after_three_quiet_hours_that_were_read() {
    let opened = heavy(100, WAIT, true);
    assert_eq!(after(&opened, 102, &[], &quiet([101, 102])), AfterHour::Undecided);
    assert_eq!(after(&opened, 103, &[], &quiet([101, 102, 103])), AfterHour::Over { since: UtcHour(101) });
    assert_eq!(after(&opened, 104, &[], &quiet([101, 102])), AfterHour::Undecided);
    // The hours before it was opened don't count.
    assert_eq!(after(&opened, 101, &[], &quiet([98, 99, 100, 101])), AfterHour::Undecided);
}

#[test]
fn with_other_rules_for_texts_nobody_can_follow_it() {
    let rules = TextRules { comparison: TEXT_RULES.comparison + 1, ..TEXT_RULES };
    let opened = HeavyStatement { text_rules: rules, ..heavy(100, WAIT, true) };
    assert_eq!(after(&opened, 103, &[heavy(103, WAIT, true)], &quiet([101, 102, 103])), AfterHour::Lost);
}
