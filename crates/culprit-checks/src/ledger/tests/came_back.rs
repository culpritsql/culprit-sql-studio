//! One statement, hour after hour: when its incident opens, when it's over, and when it comes back or is a daily pattern.
use super::*;
use culprit_model::{
    NativeQueryIdentity, TelemetryInterval,
    derived_diagnosis::CollectedQueryPopulation,
    workload::{
        family::{FamilyBasis, FamilyMember, RecordedPeriod, RecordedWork, StatementFamily},
        heavy::{HeavyStatement, HeavyWork, RecordedHour},
        share::{EarlierHours, HourCompared, RankedStatements},
    },
};
use culprit_protocol::{IntervalRecording, QueryIdGeneration};

/// 2030-05-06, a Monday.
const MONDAY: i64 = 22_040;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Said {
    Opened,
    Over,
    CameBack,
}
use Said::{CameBack, Opened, Over};

struct Incident {
    opened: HeavyStatement,
    since: UtcInstant,
    last_seen_at: UtcInstant,
    quiet_since: Option<UtcHour>,
    whole_hour: Vec<HeavyWork>,
}

/// What a collector saves, and what it says about each hour.
#[derive(Default)]
struct Replayed {
    hours: Vec<HourPage>,
    days: Vec<DayPage>,
    incident: Option<Incident>,
    said: Vec<((i64, i64), Said)>,
    /// Of each read in which the statement ran.
    compared: BTreeMap<(i64, i64), EarlierHours>,
}

/// `minutes` is what the statement needed in an hour of a day. Nothing else ran.
fn replay(days: i64, minutes: impl Fn(i64, i64) -> f64) -> Replayed {
    replay_in_parts(1, days, minutes)
}

/// The source is read so many times an hour. The statement runs from the start of an hour on.
fn replay_in_parts(parts: i64, days: i64, minutes: impl Fn(i64, i64) -> f64) -> Replayed {
    let mut replayed = Replayed::default();
    let length = 60 / parts;
    for (day, hour) in (0..days).flat_map(|day| (0..24).map(move |hour| (day, hour))) {
        for from in (0..60).step_by(length as usize) {
            let own = (minutes(day, hour) - from as f64).clamp(0.0, length as f64);
            replayed.read((day, hour), (from, from + length), own);
        }
    }
    replayed
}

impl Replayed {
    fn read(&mut self, at: (i64, i64), (from, until): (i64, i64), minutes: f64) {
        let hour = UtcHour((MONDAY + at.0) * 24 + at.1);
        self.close_days(hour);
        let time = |minute: i64| match u16::try_from(minute * 60).unwrap() {
            0 => hour.start().unwrap(),
            3_600 => hour.earlier(-1).start().unwrap(),
            seconds => part(0, seconds).part_of(hour).unwrap().until,
        };
        let (from, until) = (time(from), time(until));
        let interval =
            TelemetryInterval { native_id: hour.0.to_string(), from: from.to_string(), until: until.to_string() };
        let mut ranked = RankedStatements::without_work(interval.clone());
        if minutes > 0.0 {
            let work = RecordedWork { calls: 10.0, elapsed_ms: Some(minutes * 60_000.0), ..RecordedWork::nothing() };
            ranked.whole[0].work.add(&work);
            ranked.statements.push(statement_with(RecordedPeriod::one(interval.clone(), work)));
        }
        let read = ReadInterval {
            scope: "database-1".into(),
            source: "history".into(),
            query_ids: QueryIdGeneration::InTarget,
            recording: IntervalRecording::Throughout,
            read_at: until.clone(),
            input: Digest::sha256(until.as_str().as_bytes()),
        };
        let mut page = page_of(read, &ranked).unwrap().unwrap();
        let mut recorded = RecordedHour {
            history: CollectedQueryPopulation::Unpartitioned,
            hour: hour.start().unwrap(),
            until: until.clone(),
            heavy: vec![],
            finished: vec![],
        };
        let was_large = || self.hours.last().is_some_and(|page| page.hour == hour && !page.large_so_far.is_empty());
        if minutes > 0.0 || was_large() {
            let saved = Saved(self.hours.clone(), self.days.clone());
            let earlier = read_earlier(&saved, ["database-1"], hour).unwrap();
            let said = compare(&mut ranked, &mut page, &earlier).unwrap();
            (recorded.heavy, recorded.finished) = (said.heavy, said.finished);
            assert!(ranked.is_valid());
            let elapsed = ranked.compared.into_iter().find(|one| one.measure == WorkMeasure::Elapsed);
            self.compared.extend(elapsed.map(|one| (at, one.earlier)));
        }
        match self.hours.last_mut().filter(|page| page.hour == hour) {
            Some(saved) => assert_eq!(take(saved, page), Taken::Added),
            None => self.hours.push(page),
        }
        let said = self.follow(hour, &recorded, &until);
        self.said.extend(said.map(|said| (at, said)));
    }

    /// The hours of a day are saved for as long as a collector keeps them.
    fn close_days(&mut self, now: UtcHour) {
        let open = first_open_hour(now);
        let closed: Vec<_> = self.hours.extract_if(.., |page| page.hour < open).collect();
        self.days.extend(day(closed));
    }

    /// Core does this with the saved incidents.
    fn follow(&mut self, hour: UtcHour, read: &RecordedHour, until: &UtcInstant) -> Option<Said> {
        let ledger = || open(self.hours.clone(), hours_to_follow(hour));
        if let Some(incident) = self.incident.as_mut().filter(|incident| incident.quiet_since.is_none()) {
            let Incident { opened, since, last_seen_at, whole_hour: finished, .. } = incident;
            finished.extend(whole_hour(opened, read));
            return match after_hour(OpenIncident { opened, since, last_seen_at }, read, &ledger()) {
                AfterHour::Over { quiet } => {
                    incident.quiet_since = Some(quiet.start);
                    Some(Over)
                }
                AfterHour::GoesOn => {
                    last_seen_at.clone_from(until);
                    None
                }
                AfterHour::Known | AfterHour::Undecided => None,
                AfterHour::Lost => panic!("the rules are the same"),
            };
        }
        let now = opening(read.heavy.first()?, &ledger())?;
        match &mut self.incident {
            Some(ended) if comes_back(&ended.opened, ended.quiet_since.unwrap(), &now) => {
                (ended.since, ended.last_seen_at, ended.quiet_since) = (now.hour, until.clone(), None);
                Some(CameBack)
            }
            other => {
                let (since, last_seen_at) = (now.hour.clone(), until.clone());
                *other = Some(Incident { opened: now, since, last_seen_at, quiet_since: None, whole_hour: vec![] });
                Some(Opened)
            }
        }
    }

    fn verdict(&self, day: i64, hour: i64) -> HourCompared {
        self.compared[&(day, hour)].compared
    }
}

fn statement_with(period: RecordedPeriod) -> StatementFamily {
    let query = NativeQueryIdentity { query_id: "42".into(), qualifiers: BTreeMap::new() };
    let member = FamilyMember { query, object: None, plans: vec![], periods: vec![period] };
    StatementFamily {
        id: with_text("SELECT 1"),
        basis: FamilyBasis::VerifiedDefinition,
        text_digest: Some(text_digest("SELECT 1")),
        differs_in: BTreeSet::new(),
        also_in_callers: false,
        members: vec![member],
        omitted: None,
    }
}

#[test]
fn it_comes_back_after_a_pause_of_hours_and_is_another_one_after_more_than_a_day() {
    let again = |day, hour| {
        replay(5, move |on, at| if (on, at) == (day, hour) || (on == 2 && (10..12).contains(&at)) { 40.0 } else { 0.0 })
    };
    let quiet_hours = again(2, 16);
    assert_eq!(quiet_hours.said, [((2, 10), Opened), ((2, 14), Over), ((2, 16), CameBack), ((2, 19), Over)]);
    let earlier = &quiet_hours.compared[&(2, 16)];
    assert_eq!((earlier.compared, earlier.hours, earlier.in_incident), (HourCompared::Unusual, 22, 2));
    let last = Some(UtcHour((MONDAY + 2) * 24 + 11));
    assert_eq!(earlier.last.as_ref().map(UtcHour::containing), last, "when it was last like this");
    // The first quiet hour was the one from 12:00.
    let last_time = again(3, 12);
    assert_eq!(last_time.said[2..], [((3, 12), CameBack), ((3, 15), Over)]);
    assert_eq!(again(3, 13).said[2..], [((3, 13), Opened), ((3, 16), Over)]);
    assert_eq!(again(3, 18).said[2..], [((3, 18), Opened), ((3, 21), Over)], "after thirty hours");
}

#[test]
fn it_has_to_be_twice_as_much_as_its_highest_normal_hour_to_come_back() {
    let again = |minutes| {
        replay(3, move |day, hour| match (day, hour) {
            (2, 10) => 40.0,
            (2, 16) => minutes,
            _ => 5.0,
        })
    };
    assert_eq!(again(9.9).said, [((2, 10), Opened), ((2, 13), Over)]);
    assert_eq!(again(10.0).said[2], ((2, 16), CameBack));
}

#[test]
fn a_statement_that_stays_high_has_one_incident_however_long_it_lasts() {
    let high = replay(20, |day, _| if day < 2 { 0.0 } else { 40.0 });
    assert_eq!(high.said, [((2, 0), Opened)]);
    // After a day, none of the hours before is a normal one.
    let after_a_day = &high.compared[&(3, 1)];
    assert_eq!((after_a_day.compared, after_a_day.hours), (HourCompared::TooFewHours, 0));
    assert_eq!(after_a_day.in_incident, 24);
    // The incident calls the level normal only when the finding of the same hour does so too.
    let started = UtcHour((MONDAY + 2) * 24);
    let normal: Vec<_> = (high.compared.iter())
        .filter(|((day, hour), _)| is_normal_by_now(started, UtcHour((MONDAY + day) * 24 + hour)))
        .collect();
    assert_eq!(normal.first().map(|(at, _)| **at), Some((13, 0)));
    assert_eq!(normal.len(), 7 * 24);
    assert!(normal.iter().all(|(_, earlier)| earlier.compared == HourCompared::Usual && earlier.in_incident == 0));
}

#[test]
fn a_new_nightly_job_is_one_incident_that_comes_back_once() {
    let nightly = replay(9, |day, hour| if day >= 2 && hour == 23 { 40.0 } else { 0.0 });
    assert_eq!(nightly.said, [((2, 23), Opened), ((3, 2), Over), ((3, 23), CameBack), ((4, 2), Over)]);
    for day in 4..9 {
        assert_eq!(nightly.verdict(day, 23), HourCompared::Daily, "day {day}");
        let last = nightly.compared[&(day, 23)].last.as_ref().map(UtcHour::containing);
        assert_eq!(last, Some(UtcHour((MONDAY + day - 1) * 24 + 23)));
    }
}

#[test]
fn a_bad_query_at_the_same_time_every_day_is_a_pattern_from_the_third_day_on() {
    let bad = replay(8, |day, hour| if day >= 2 && (10..13).contains(&hour) { 40.0 } else { 0.0 });
    assert_eq!(bad.said, [((2, 10), Opened), ((2, 15), Over), ((3, 10), CameBack), ((3, 15), Over)]);
    let daily = (4..8).flat_map(|day| (10..13).map(move |hour| (day, hour)));
    assert!(daily.into_iter().all(|(day, hour)| bad.verdict(day, hour) == HourCompared::Daily));
}

/// A job that has run every night for longer than anybody watched, and one night that is different.
fn known_job(night: (i64, i64), minutes: f64) -> Replayed {
    replay(17, move |day, hour| match (day, hour) {
        at if at == night => minutes,
        // It ran one hour later than usual.
        (day, 23) if (day + 1, 0) == night => 0.0,
        (_, 23) => 20.0,
        _ => 0.0,
    })
}

#[test]
fn a_job_that_has_run_for_weeks_can_start_an_hour_later() {
    let late = known_job((16, 0), 20.0);
    assert_eq!(late.said, []);
    assert_eq!(late.verdict(16, 0), HourCompared::Daily);
}

#[test]
fn twice_as_much_as_every_night_is_an_incident() {
    assert_eq!(known_job((15, 23), 39.0).said, []);
    let twice = known_job((15, 23), 40.0);
    assert_eq!(twice.said[0], ((15, 23), Opened));
    assert_eq!(twice.verdict(15, 23), HourCompared::Unusual);
}

#[test]
fn for_a_job_on_working_days_the_week_before_decides_on_monday() {
    let working_days = |late: (i64, i64)| {
        replay(16, move |day, hour| {
            let is_late = (day + 1, 0) == late;
            if (day, hour) == late || (day % 7 < 5 && hour == 23 && !is_late) { 20.0 } else { 0.0 }
        })
    };
    // Both days before were a weekend.
    let monday = working_days((-1, 0));
    assert_eq!((&monday.said[..], monday.verdict(7, 23)), (&[][..], HourCompared::Scheduled));
    let last = monday.compared[&(7, 23)].last.as_ref().map(UtcHour::containing);
    assert_eq!(last, Some(UtcHour(MONDAY * 24 + 23)));
    // On Tuesday it's an hour late. Monday alone wouldn't be enough.
    let tuesday = working_days((9, 0));
    assert_eq!((&tuesday.said[..], tuesday.verdict(9, 0)), (&[][..], HourCompared::Scheduled));
}

/// A source that is read every few minutes opens the same incidents in the same hours, only earlier in the hour.
#[test]
fn an_hour_read_in_parts_opens_and_ends_the_same_incidents() {
    type Minutes = fn(i64, i64) -> f64;
    let patterns: [(i64, i64, Minutes); 5] = [
        (4, 12, |day, hour| if day == 2 && (10..12).contains(&hour) || (day, hour) == (2, 16) { 40.0 } else { 0.0 }),
        (3, 12, |day, hour| if (day, hour) == (2, 10) { 40.0 } else { 5.0 }),
        (3, 12, |day, hour| if (day, hour) == (2, 10) { 9.9 } else { 5.0 }),
        (8, 4, |day, hour| if day >= 2 && hour == 23 { 40.0 } else { 0.0 }),
        (13, 4, |day, hour| match (day, hour) {
            (12, 0) => 20.0,
            (11, 23) => 0.0,
            (_, 23) => 20.0,
            _ => 0.0,
        }),
    ];
    let said = |parts, days, minutes: Minutes| replay_in_parts(parts, days, minutes).said;
    let whole: Vec<_> = patterns.iter().map(|&(days, _, minutes)| said(1, days, minutes)).collect();
    assert_eq!(whole.iter().map(Vec::len).collect::<Vec<_>>(), [4, 2, 0, 4, 0]);
    for (&(days, parts, minutes), whole) in patterns.iter().zip(whole) {
        assert_eq!(said(parts, days, minutes), whole);
    }
}

#[test]
fn an_incident_that_opened_after_minutes_gets_the_numbers_of_the_whole_hour() {
    let read = replay_in_parts(12, 3, |day, hour| if (day, hour) == (2, 10) { 40.0 } else { 0.0 });
    let incident = read.incident.unwrap();
    let part = incident.opened.so_far.as_ref().unwrap();
    // Six minutes are enough, and the second read is the first one that has them.
    assert_eq!((part.seconds, incident.opened.work[0].own_seconds), (600, 600));
    let [whole] = &incident.whole_hour[..] else { panic!("once: {:?}", incident.whole_hour) };
    assert_eq!((whole.own_seconds, whole.whole_seconds, whole.extent), (2_400, 2_400, WorkExtent::Exact));
}
