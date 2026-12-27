use super::*;
use culprit_model::Digest;
use culprit_protocol::{IntervalRecording, QueryIdGeneration, saved_scan::SampledStatement};

const HOUR: i64 = 500_000;

fn read(until: i64) -> ReadInterval {
    let read_at = at(until);
    let input = Digest::sha256(until.to_string().as_bytes());
    let (scope, source) = ("database-1".into(), "sessions-of-node-1".into());
    let (query_ids, recording) = (QueryIdGeneration::InTarget, IntervalRecording::Throughout);
    ReadInterval { scope, source, query_ids, recording, read_at, input }
}

/// The seconds are counted from the first hour.
fn at(second: i64) -> UtcInstant {
    UtcInstant::parse(&culprit_model::format::iso_from_epoch((HOUR * 3_600 + second) as f64)).unwrap()
}

fn id(query: &str) -> StatementId {
    StatementId::HashOnly { hash: query.into(), schema: None }
}

fn time(seconds: u32) -> SampledTime {
    SampledTime { estimated_ms: f64::from(seconds) * 1_000.0, samples: seconds }
}

/// A sample every second. `statements` says how many of them each one has, and `others` those of all other work.
fn sampled(from: i64, until: i64, statements: &[(&str, u32)], others: u32) -> ActiveSamples {
    let all: u32 = statements.iter().map(|(_, seconds)| seconds).sum();
    let statements = statements.iter().map(|&(query, seconds)| SampledStatement {
        id: id(query),
        time: time(seconds),
        rows: Vec::new(),
    });
    ActiveSamples {
        from: at(from),
        until: at(until),
        whole: time(all + others),
        statements: statements.collect(),
        row: 0,
    }
}

/// What the hours before left, and what a new capture says.
#[derive(Default)]
struct Kept(Vec<HourPage>);

impl Kept {
    fn see(&mut self, samples: &ActiveSamples) -> Vec<SampledHour> {
        let until = second(&samples.until) - HOUR * 3_600;
        let seen = see_samples(&read(until), samples, &self.0).unwrap();
        for page in seen.pages {
            assert!(page.is_valid(), "{page:?}");
            match self.0.iter_mut().find(|known| known.hour == page.hour) {
                Some(known) => {
                    take(known, page);
                }
                None => self.0.push(page),
            }
        }
        assert!(seen.unusual.iter().all(SampledHour::is_valid), "{:?}", seen.unusual);
        seen.unusual
    }

    /// An hour of captures of five minutes. Each statement has so many seconds in the hour.
    fn hour(&mut self, hour: i64, statements: &[(&str, u32)], others: u32) -> Vec<SampledHour> {
        let each: Vec<_> = statements.iter().map(|&(query, seconds)| (query, seconds / 12)).collect();
        let captures = (0..12).flat_map(|part| {
            let from = hour * 3_600 + part * 300;
            self.see(&sampled(from, from + 300, &each, others / 12))
        });
        captures.collect()
    }
}

/// So many quiet hours, and then one with this work. What is said about it comes with the next capture.
fn after(quiet: i64, own: u32, others: u32) -> Vec<SampledHour> {
    let mut kept = Kept::default();
    for hour in 0..quiet {
        assert_eq!(kept.hour(hour, &[("42", 120)], 1_200), []);
    }
    assert_eq!(kept.hour(quiet, &[("42", own)], others), [], "the hour isn't over yet");
    kept.see(&sampled((quiet + 1) * 3_600, (quiet + 1) * 3_600 + 300, &[], 0))
}

#[test]
fn a_statement_far_above_its_hours_before_is_named_once_the_hour_is_over() {
    let found = after(3, 1_200, 1_200);
    let [hour] = found.as_slice() else { panic!("{found:?}") };
    assert_eq!((&hour.statement, hour.from.clone()), (&id("42"), at(3 * 3_600)));
    assert_eq!((hour.own, hour.whole, hour.watched_seconds), (time(1_200), time(2_400), 3_600));
    assert_eq!((hour.earlier.read, hour.earlier.highest), (3, 120_000.0));
}

#[test]
fn the_limits_are_those_of_recorded_work() {
    let is_found = |own, others| !after(3, own, others).is_empty();
    assert!(is_found(360, 0) && !is_found(348, 0), "six minutes");
    assert!(is_found(600, 1_800) && !is_found(600, 1_812), "a quarter of the hour");
    assert!(after(2, 1_200, 1_200).is_empty(), "two hours don't say what is normal");

    let mut kept = Kept::default();
    for hour in 0..3 {
        kept.hour(hour, &[("42", 600)], 600);
    }
    kept.hour(3, &[("42", 1_188)], 0);
    assert_eq!(kept.see(&sampled(4 * 3_600, 4 * 3_600 + 300, &[], 0)), [], "less than twice as much");
}

#[test]
fn a_statement_stays_unusual_until_it_was_quiet_for_three_hours() {
    let mut kept = Kept::default();
    for hour in 0..3 {
        kept.hour(hour, &[("42", 120)], 1_200);
    }
    // Four hours in a row are more than the three that would make it normal.
    for hour in 3..7 {
        kept.hour(hour, &[("42", 1_200)], 1_200);
    }
    let found = kept.see(&sampled(7 * 3_600, 7 * 3_600 + 300, &[], 0));
    assert_eq!((found[0].earlier.in_incident, found[0].earlier.highest), (3, 120_000.0));
}

#[test]
fn a_statement_that_no_hour_had_before_needs_a_whole_day_without_it() {
    let new_after = |hours: i64| {
        let mut kept = Kept::default();
        for hour in 0..hours {
            kept.hour(hour, &[("7", 120)], 600);
        }
        kept.hour(hours, &[("42", 1_200)], 600);
        kept.see(&sampled((hours + 1) * 3_600, (hours + 1) * 3_600 + 300, &[], 0))
    };
    assert_eq!(new_after(23), [], "nobody watched the first of the 24 hours");
    let found = new_after(24);
    assert_eq!((found.len(), found[0].earlier.highest), (1, 0.0));
}

#[test]
fn an_hour_with_gaps_counts_if_most_of_it_was_watched_and_says_how_much() {
    let with_gap = |missing: i64| {
        let mut kept = Kept::default();
        for hour in 0..3 {
            kept.hour(hour, &[("42", 120)], 1_200);
        }
        let from = 3 * 3_600;
        kept.see(&sampled(from, from + 1_800, &[("42", 900)], 0));
        kept.see(&sampled(from + 1_800 + missing, from + 3_600, &[("42", 900)], 0));
        kept.see(&sampled(from + 3_600, from + 3_900, &[], 0))
    };
    assert_eq!(with_gap(720)[0].watched_seconds, 2_880);
    assert_eq!(with_gap(721), [], "four fifths of the hour are missing a second");
}

#[test]
fn captures_that_overlap_count_no_second_twice() {
    let mut kept = Kept::default();
    kept.see(&sampled(0, 300, &[("42", 300)], 0));
    kept.see(&sampled(200, 500, &[("42", 300)], 0));
    let of = |kept: &Kept| {
        let subject = CauseSubject::Statement { id: id("42") };
        kept.0[0].entries[&LedgerKey { subject, by: None, measure: LedgerMeasure::ActiveEstimate }].size()
    };
    assert_eq!((of(&kept).round(), kept.0[0].covered.parts()), (500_000.0, &[(0, 500)][..]));
    // The same capture again changes nothing.
    kept.see(&sampled(200, 500, &[("42", 300)], 0));
    assert_eq!(of(&kept).round(), 500_000.0);
}

#[test]
fn a_capture_over_the_end_of_an_hour_counts_for_both_and_judges_the_first() {
    let mut kept = Kept::default();
    for hour in 0..3 {
        kept.hour(hour, &[("42", 120)], 1_200);
    }
    let from = 3 * 3_600;
    assert_eq!(kept.see(&sampled(from, from + 3_480, &[("42", 1_800)], 0)), []);
    let over_the_end = sampled(from + 3_480, from + 3_780, &[("42", 300)], 0);
    let found = kept.see(&over_the_end);
    assert_eq!(found[0].own, time(1_920));
    assert_eq!(kept.see(&over_the_end), found, "it says the same when it's judged again");
    assert_eq!(kept.see(&sampled(from + 3_780, from + 4_080, &[], 0)), [], "the hour was judged already");
}

#[test]
fn pages_of_other_sources_and_measures_say_nothing_about_samples() {
    let quiet = sampled(0, 300, &[("42", 10)], 0);
    let mut kept = Kept::default();
    kept.see(&quiet);
    let mut other = kept.0.pop().unwrap();
    other.source = "sessions-of-node-2".into();
    let seen = see_samples(&read(300), &quiet, &[other]).unwrap();
    assert_eq!(seen.pages[0].covered.parts(), [(0, 300)]);
}
