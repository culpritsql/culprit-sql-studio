use super::{super::ranked::tests::*, *};
use crate::ledger::HoursBefore;
use culprit_model::{
    ledger::{Covered, HourPage},
    workload::family::{FollowedAs, StatementId},
};

const SECOND: f64 = 1_000.0;

/// The page of an hour so many hours before now, in which the only statement ran for 100 seconds and waited.
fn hour(before: i64, locks: f64, latches: f64) -> HourPage {
    let mut ranked = ranked(FROM, UNTIL, None);
    ranked.statements[0].members.truncate(1);
    let change = |work: &mut culprit_model::workload::family::RecordedWork| {
        work.elapsed_ms = Some(100.0 * SECOND);
        work.totals.waits.as_mut().unwrap().known_ms =
            [(WaitClass::Lock, locks * SECOND), (WaitClass::Latch, latches * SECOND)].into();
    };
    change(&mut ranked.whole[0].work);
    change(&mut ranked.statements[0].members[0].periods[0].work);
    let page = page(&ranked).unwrap();
    HourPage { hour: page.hour.earlier(before), ..page }
}

fn of(pages: Vec<HourPage>) -> ContendedTime {
    let before = hour(-1, 0.0, 0.0).hour;
    contended(&Ledger::of(pages, HoursBefore { before, hours: 25 }), |_| true)
}

fn waited(day: &ContendedTime) -> Vec<(WaitClass, f64)> {
    day.waits.iter().map(|wait| (wait.class, wait.waited_ms / SECOND)).collect()
}

#[test]
fn a_day_adds_up_the_waits_for_others() {
    let day = of((0..24).map(|before| hour(before, 10.0, 5.0)).collect());
    assert_eq!((day.hours, day.read, day.elapsed_ms), (24, 24, 2_400.0 * SECOND));
    assert_eq!(waited(&day), [(WaitClass::Lock, 240.0), (WaitClass::Latch, 120.0)]);
    assert_eq!(day.ratio(), Some(0.15));
    let longest = day.waits[0].longest.as_ref().unwrap();
    assert_eq!((&longest.statement, longest.waited_ms), (&ranked(FROM, UNTIL, None).statements[0].id, 240.0 * SECOND));
}

#[test]
fn the_longest_waiter_has_no_name_if_it_may_not_be_the_applications() {
    let page = hour(0, 10.0, 0.0);
    let day =
        contended(&Ledger::of(vec![page.clone()], HoursBefore { before: UtcHour(page.hour.0 + 1), hours: 24 }), |_| {
            false
        });
    assert_eq!((waited(&day)[0], &day.waits[0].longest), ((WaitClass::Lock, 10.0), &None));
}

#[test]
fn a_statement_with_two_ids_waited_for_both() {
    let first = hour(0, 10.0, 0.0);
    let mut before = hour(1, 10.0, 0.0);
    let id = ranked(FROM, UNTIL, None).statements[0].id.clone();
    let other = StatementId::HashOnly { hash: "0B".into(), schema: None };
    let renamed = |key: LedgerKey| match key.subject {
        CauseSubject::Statement { .. } => LedgerKey { subject: CauseSubject::Statement { id: other.clone() }, ..key },
        _ => key,
    };
    before.entries = before.entries.into_iter().map(|(key, value)| (renamed(key), value)).collect();
    before.matching_calls.clear();
    before.followed = [(other.clone(), FollowedAs::Statement { id: id.clone() })].into();
    let longest = of(vec![first.clone(), before.clone()]).waits[0].longest.clone().unwrap();
    assert_eq!((longest.statement, longest.waited_ms), (id, 20.0 * SECOND));
    // If it can be either of two, nobody says that it waited.
    before.followed = [(other, FollowedAs::OneOfSeveral)].into();
    let longest = of(vec![first, before]).waits[0].longest.clone().unwrap();
    assert_eq!(longest.waited_ms, 10.0 * SECOND);
}

#[test]
fn an_hour_that_is_missing_or_older_doesn_t_count() {
    let mut half = hour(1, 50.0, 0.0);
    half.covered = Covered::part(0, 1_800).unwrap();
    let mut unmeasured = hour(2, 50.0, 0.0);
    unmeasured.measured.remove(&LedgerMeasure::Work(WorkMeasure::Wait { class: WaitClass::Latch }));
    let day = of(vec![hour(0, 1.0, 0.0), half, unmeasured, hour(24, 50.0, 0.0)]);
    assert_eq!((day.read, day.elapsed_ms), (1, 100.0 * SECOND));
    assert_eq!(waited(&day), [(WaitClass::Lock, 1.0), (WaitClass::Latch, 0.0)]);
    assert_eq!(day.waits[1].longest, None);
    assert_eq!(of(Vec::new()).ratio(), None);
}
