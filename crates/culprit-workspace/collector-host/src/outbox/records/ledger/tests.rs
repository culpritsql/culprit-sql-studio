use super::*;
use crate::outbox::{
    fixture::{FixtureCaptures, journal},
    repository::CaptureJournal,
};
use culprit_model::{
    Digest, UtcInstant, WaitClass,
    ledger::{
        BusiestHours, Combined, Covered, HoursOfDay, LastingQueryId, LedgerKey, LedgerMeasure, LedgerValue, LeftOut,
        PlanInHour, PlansOfQueries,
    },
    workload::{
        family::{StatementId, WorkExtent},
        share::WorkMeasure,
    },
};

fn statement(number: usize) -> CauseSubject {
    let id = StatementId::HashAndText {
        hash: format!("0x{number:016X}"),
        schema: Some("dbo".into()),
        text_digest: Digest::sha256(&number.to_le_bytes()).into_string(),
    };
    CauseSubject::Statement { id }
}

fn elapsed(subject: CauseSubject) -> LedgerKey {
    LedgerKey { subject, by: None, measure: LedgerMeasure::Work(WorkMeasure::Elapsed) }
}

fn page(scope: &str, hour: i64, entries: Vec<(LedgerKey, f64)>) -> HourPage {
    let value = |measure: LedgerMeasure, amount| match measure.combined() {
        Combined::Highest => LedgerValue::Highest { value: amount },
        _ => LedgerValue::Sum { amount, extent: WorkExtent::Exact },
    };
    HourPage {
        scope: scope.into(),
        source: "history".into(),
        hour: UtcHour(hour),
        epoch: "first".into(),
        text_rules: None,
        read_at: UtcInstant::parse("2030-05-06T05:01:00Z").unwrap(),
        input: Digest::sha256(&hour.to_le_bytes()),
        covered: Covered::whole(),
        skipped: false,
        measured: entries.iter().map(|(key, _)| key.measure).collect(),
        entries: entries.into_iter().map(|(key, amount)| (key.clone(), value(key.measure, amount))).collect(),
        left_out: BTreeMap::new(),
        partly_listed: Default::default(),
        large_so_far: Default::default(),
        matching_calls: BTreeMap::new(),
        plans: BTreeMap::new(),
        followed: BTreeMap::new(),
        events: BTreeMap::new(),
    }
}

/// Of so many queries, each with one plan that ran in this hour.
fn plans(queries: usize, hour: i64) -> PlansOfQueries {
    let start = UtcHour(hour).start().unwrap().millis();
    let at = |second: i64| UtcInstant::from_millis(start + (30 * 60 + second) * 1_000 + 123).unwrap();
    let of = |query: usize| {
        let id = Digest::sha256(&query.to_le_bytes());
        let amount = query as f64 * 611_953.0 + 0.123;
        let plan = PlanInHour {
            native_id: (1_000_000 + query).to_string(),
            runs: 10_000.0,
            elapsed_ms: amount,
            cpu_ms: Some(amount),
            logical_reads: Some(amount * 1_000.0),
            first: at(10),
            last: at(59),
            is_forced: Some(false),
        };
        (LastingQueryId(id.clone()), [(id, plan)].into())
    };
    (0..queries).map(of).collect()
}

fn day_of(page: &HourPage) -> DayPage {
    let (day, hour) = page.hour.in_day();
    let mut read = HoursOfDay::default();
    read.insert(hour);
    let busiest = |amount| BusiestHours { amount, hours: read };
    DayPage {
        scope: page.scope.clone(),
        source: page.source.clone(),
        day,
        epoch: page.epoch.clone(),
        text_rules: page.text_rules,
        measured: page.measured.iter().map(|&measure| (measure, read)).collect(),
        entries: page.entries.clone(),
        busiest: page
            .entries
            .iter()
            .filter(|(key, _)| key.has_busiest_hours())
            .map(|(key, value)| (key.clone(), busiest(value.size())))
            .collect(),
        left_out: page.left_out.clone(),
        followed: page.followed.clone(),
    }
}

const ALL_HOURS: Range<UtcHour> = UtcHour(i64::MIN)..UtcHour(i64::MAX);

fn hours_of(journal: &CaptureJournal<FixtureCaptures>, scope: &str) -> Vec<HourPage> {
    journal.with_conn(|conn| hours(conn, scope, ALL_HOURS)).unwrap()
}

#[test]
fn an_hour_is_saved_once_and_only_with_its_own_scope() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let first = page("database-1", 50, vec![(elapsed(statement(1)), 5.0), (elapsed(statement(2)), 1.0)]);
    let corrected = page("database-1", 50, vec![(elapsed(statement(2)), 7.0)]);
    let other = page("database-2", 50, vec![(elapsed(statement(2)), 9.0)]);
    journal
        .with_tx(|tx| {
            save_hour(tx, &first)?;
            save_hour(tx, &page("database-1", 51, vec![]))?;
            save_hour(tx, &other)?;
            save_hour(tx, &corrected)
        })
        .unwrap();
    assert_eq!(hours_of(&journal, "database-1"), [corrected, page("database-1", 51, vec![])]);
    assert_eq!(hours_of(&journal, "database-2"), [other]);
    assert_eq!(hours_of(&journal, "database-3"), []);
    let last = journal.with_conn(|conn| hours(conn, "database-1", UtcHour(51)..UtcHour(52))).unwrap();
    assert_eq!(last.len(), 1);
    let sizes = journal.with_conn(|conn| saved_hours(conn, "database-1")).unwrap();
    let sizes: Vec<_> = sizes.iter().map(|saved| (saved.hour.0, saved.source.as_str(), saved.subjects)).collect();
    assert_eq!(sizes, [(50, "history", 1), (51, "history", 0)]);
    assert_eq!(journal.with_conn(scopes).unwrap(), 2);
}

#[test]
fn a_write_that_fails_leaves_the_pages_as_they_were() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let failed: Result<()> = journal.with_tx(|tx| {
        save_hour(tx, &page("database-1", 50, vec![(elapsed(statement(1)), 5.0)]))?;
        Err(integrity())
    });
    assert!(failed.is_err());
    assert_eq!((hours_of(&journal, "database-1"), journal.with_conn(charged_bytes).unwrap()), (vec![], 0));
}

#[test]
fn a_closed_day_takes_the_place_of_its_hours_and_is_forgotten_with_its_subjects() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let busy = |hour, number| page("database-1", hour, vec![(elapsed(statement(number)), 5.0)]);
    // The first two hours are the last one of day 1 and the first one of day 2.
    let day = day_of(&busy(48, 2));
    journal
        .with_tx(|tx| {
            [busy(47, 1), busy(48, 2), busy(71, 3), busy(72, 4)].iter().try_for_each(|page| save_hour(tx, page))?;
            close_day(tx, &day)
        })
        .unwrap();
    let left: Vec<_> = hours_of(&journal, "database-1").iter().map(|page| page.hour.0).collect();
    assert_eq!(left, [47, 72]);
    let days = |journal: &CaptureJournal<_>, from| {
        journal.with_conn(|conn| days(conn, "database-1", UtcDay(from)..UtcDay(9))).unwrap()
    };
    assert_eq!((days(&journal, 0), days(&journal, 3)), (vec![day.clone()], vec![]));
    let oldest = |scope| journal.with_conn(|conn| oldest_day(conn, scope)).unwrap();
    assert_eq!((oldest("database-1"), oldest("database-2")), (Some(UtcDay(2)), None));

    let named = |journal: &CaptureJournal<_>| {
        let subjects = journal.with_conn(|conn| subjects(conn, 1)).unwrap();
        subjects.into_values().collect::<BTreeSet<_>>()
    };
    journal.with_tx(|tx| forget_before(tx, "database-1", UtcDay(2))).unwrap();
    assert_eq!(days(&journal, 0), [day], "the first day that stays");
    assert_eq!(named(&journal), [1, 2, 4].map(statement).into());
    journal.with_tx(|tx| forget_before(tx, "database-1", UtcDay(3))).unwrap();
    assert_eq!((days(&journal, 0), named(&journal)), (vec![], [1, 4].map(statement).into()));
    journal.with_tx(|tx| remove_hour(tx, "database-1", "history", UtcHour(47))).unwrap();
    assert_eq!(hours_of(&journal, "database-1").len(), 1);
}

#[test]
fn an_hour_can_be_read_as_long_as_it_stays_whatever_its_statements_go_on_as() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let id = |number| match statement(number) {
        CauseSubject::Statement { id } => id,
        other => panic!("{other:?}"),
    };
    let mut hour = page("database-1", 72, vec![(elapsed(statement(1)), 5.0)]);
    // Only this names the statements 2 and 3.
    hour.followed = [(id(1), FollowedAs::Statement { id: id(2) }), (id(3), FollowedAs::OneOfSeveral)].into();
    journal
        .with_tx(|tx| {
            save_hour(tx, &hour)?;
            save_hour(tx, &page("database-1", 24, vec![(elapsed(statement(4)), 5.0)]))?;
            forget_before(tx, "database-1", UtcDay(3))
        })
        .unwrap();
    assert!(hours_of(&journal, "database-1").contains(&hour));
}

#[test]
fn a_database_that_nobody_reads_any_more_leaves_nothing_behind() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let busy = |scope, hour| page(scope, hour, vec![(elapsed(statement(1)), 5.0)]);
    let forget = |journal: &mut CaptureJournal<_>, day| {
        journal.with_tx(|tx| forget_scopes_before(tx, UtcDay(day))).unwrap();
        journal.with_conn(scopes).unwrap()
    };
    journal
        .with_tx(|tx| {
            save_hour(tx, &busy("hours", 72))?;
            close_day(tx, &day_of(&busy("days", 72)))?;
            save_hour(tx, &busy("gone", 71))?;
            close_day(tx, &day_of(&busy("gone", 24)))
        })
        .unwrap();
    assert_eq!((forget(&mut journal, 2), forget(&mut journal, 3)), (3, 2));
    assert_eq!((hours_of(&journal, "gone"), hours_of(&journal, "hours").len()), (vec![], 1));
    assert_eq!(forget(&mut journal, 4), 0);
    assert_eq!(journal.with_conn(charged_bytes).unwrap(), 0);
}

#[test]
fn many_databases_share_the_room_equally_and_leave_most_of_the_journal_to_the_queue() {
    let of = |scopes, max_bytes| room(scopes, &OutboxLimits { max_bytes, max_captures: 2 });
    let usual = OutboxLimits::default().max_bytes;
    assert_eq!([0, 1, 128].map(|scopes| of(scopes, usual)), [2 << 20; 3]);
    assert_eq!([256, 1_024].map(|scopes| of(scopes, usual)), [1 << 20, 256 << 10]);
    assert_eq!(
        [(1, 64 << 20), (1, 4 << 20), (4, 4 << 20)].map(|(scopes, bytes)| of(scopes, bytes)),
        [2 << 20, 1 << 20, 256 << 10]
    );
    assert_eq!(of(1, 8 << 30), 2 << 20, "a large journal doesn't make it larger");
}

#[test]
fn the_counted_size_is_that_of_everything_that_is_saved() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let busy = |hour, number| page("database-1", hour, vec![(elapsed(statement(number)), 5.0)]);
    let size = |journal: &CaptureJournal<_>| journal.with_conn(charged_bytes).unwrap();
    let mut change = |write: &dyn Fn(&CaptureTx<'_>) -> Result<()>| {
        let before = size(&journal);
        journal.with_tx(write).unwrap();
        let saved = size(&journal);
        // Counting again gives the same number, so no change was missed.
        journal.with_tx(|tx| count_bytes(tx, 1)).unwrap();
        assert_eq!(size(&journal), saved);
        saved.cmp(&before)
    };
    use std::cmp::Ordering::{Greater, Less};
    assert_eq!(change(&|tx| save_hour(tx, &busy(30, 1))), Greater);
    assert_eq!(change(&|tx| save_hour(tx, &busy(55, 2))), Greater);
    let with_plans = HourPage { plans: plans(1, 55), ..busy(55, 2) };
    assert_eq!(change(&|tx| save_hour(tx, &with_plans)), Greater);
    assert_eq!(change(&|tx| save_hour(tx, &busy(55, 2))), Less);
    change(&|tx| close_day(tx, &day_of(&busy(30, 1))));
    assert_eq!(change(&|tx| remove_hour(tx, "database-1", "history", UtcHour(55))), Less);
    assert_eq!(change(&|tx| forget_before(tx, "database-1", UtcDay(9))), Less);
}

/// The page of a day with a hundred indexes that nobody has read for years.
fn unread_indexes(day: i64) -> HourPage {
    let index = |number: usize| {
        let digest = Digest::sha256(&number.to_le_bytes());
        let part = format!("IX_CustomerOrderHistoryLine_CustomerId_CreatedAt_{number:04} {:.12}", digest.as_str());
        CauseSubject::Object {
            schema: "dbo".into(),
            name: format!("CustomerOrderHistoryLine_{number:04}"),
            part: Some(part),
        }
    };
    let minutes = ((5 * 365 + day) * 24 * 60) as f64;
    let unread = |subject| (LedgerKey { subject, by: None, measure: LedgerMeasure::UnreadMinutes }, minutes);
    let subjects = std::iter::once(CauseSubject::Database).chain((0..100).map(index));
    HourPage {
        source: "mssql:catalog:indexes".into(),
        covered: Covered::part(0, 1).unwrap(),
        ..page("database-1", day * 24, subjects.map(unread).collect())
    }
}

/// Eleven days of hours and 24 more days, each with 32 statements that did every kind of work and also failed, and
/// another statement in the list every hour. Others were left out in each hour, and parts of it left out the listed ones
/// too. A day of them also has 120 plans in each hour, and all others have as many as may stay. The database has a hundred
/// unused indexes besides.
#[test]
fn a_full_ledger_of_one_database_fits_its_room() {
    let root = tempfile::tempdir().unwrap();
    let mut journal = journal(root.path(), 1 << 30);
    let waits = [WaitClass::Io, WaitClass::Log, WaitClass::Lock, WaitClass::Latch, WaitClass::Cpu, WaitClass::Memory];
    let work = WorkMeasure::WITHOUT_WAITS.into_iter().chain(waits.map(|class| WorkMeasure::Wait { class }));
    let ends = [LedgerMeasure::Failures, LedgerMeasure::LongestRun];
    let measures: Vec<_> = work.map(LedgerMeasure::Work).chain(ends).collect();
    let full = |hour: i64| {
        let first = usize::try_from(hour).unwrap();
        let of = |at: usize| {
            measures.iter().enumerate().map(move |(nth, &measure)| {
                let amount = (at * 7_919 + first * 104_729 + nth * 611_953) as f64;
                let is_time = match measure {
                    LedgerMeasure::Work(work) => work.unit() == culprit_model::Unit::Ms,
                    other => other == LedgerMeasure::LongestRun,
                };
                let amount = if is_time { amount + 0.123 } else { amount * 10.0 };
                (LedgerKey { measure, ..elapsed(statement(at)) }, amount)
            })
        };
        let mut page = page("database-1", hour, (0..31).chain([1_000 + first]).flat_map(of).collect());
        let sums = page.entries.keys().filter(|key| key.measure.combined() == Combined::Sum);
        page.partly_listed = sums.cloned().collect();
        page.large_so_far = page.entries.keys().take(2).cloned().collect();
        let of_first = page.entries.iter().take(measures.len());
        let left_out = of_first.map(|(key, &value)| {
            (key.measure, LeftOut { subjects: 5_000, value, highest: value.size(), unidentified: value })
        });
        page.left_out = left_out.collect();
        page.plans = plans(if hour >= 34 * 24 - 1 { 120 } else { 16 }, hour);
        page
    };
    journal
        .with_tx(|tx| {
            (24 * 24..35 * 24).try_for_each(|hour| save_hour(tx, &full(hour)))?;
            (0..24).try_for_each(|day| close_day(tx, &day_of(&full(day * 24))))?;
            (24..35).try_for_each(|day| save_hour(tx, &unread_indexes(day)))?;
            (0..24).try_for_each(|day| close_day(tx, &day_of(&unread_indexes(day))))
        })
        .unwrap();
    let used = journal.with_conn(|conn| scope_bytes(conn, "database-1")).unwrap();
    assert!(used < room(1, &OutboxLimits::default()), "{used} bytes");
    let charged = journal.with_conn(charged_bytes).unwrap();
    assert_eq!(charged, used);
    let (read, of_indexes): (Vec<_>, Vec<_>) =
        hours_of(&journal, "database-1").into_iter().partition(|page| page.source == "history");
    assert_eq!((read.len(), &read[263]), (264, &full(35 * 24 - 1)));
    assert_eq!((of_indexes.len(), &of_indexes[10]), (11, &unread_indexes(34)));
}
