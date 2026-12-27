use super::{
    AnalysisRank, Basis, CountedCase, CountedPage, JudgedAnalysis, JudgedRead, MOST_ANSWERS, NEWEST_FIRST, Reading,
    WORST_FIRST, newest, of_the_window, worst_first,
};
use culprit_model::{Counter, UtcInstant, derived_diagnosis::DerivedAttributionStatus, finding::Confidence};
use culprit_protocol::{
    EpisodeRevision, PublishedResourceWindow,
    derived_diagnosis::{DerivedAnswerKind as Kind, RankedAnswer, RankedAnswers},
};
use std::cmp::Ordering;

pub(super) fn at(minute: u32) -> UtcInstant {
    UtcInstant::parse(&format!("2026-11-13T11:{minute:02}:00Z")).unwrap()
}

/// Of the analysis with the same number as the minute until which it looked.
pub(super) fn reading(kind: Kind, case_id: &str, score: f64, seen: [u32; 2]) -> Reading {
    Reading {
        basis: match kind {
            Kind::Incident => Basis::Revision(EpisodeRevision::FIRST),
            Kind::Finding => Basis::Check("check".into()),
        },
        answer: RankedAnswer {
            kind,
            case_id: case_id.into(),
            analysis_id: format!("analysis-{}", seen[1]),
            title: String::new(),
            headline: None,
            statements: None,
            status: DerivedAttributionStatus::Unestablished,
            confidence: Confidence::Low,
            score,
            action: None,
            is_open: false,
            moments: None,
            seen_from: at(seen[0]),
            seen_until: at(seen[1]),
            readings: 1,
        },
    }
}

/// From minute 10 to minute 30.
pub(super) fn window() -> PublishedResourceWindow {
    PublishedResourceWindow { from: at(10).canonical(), until: at(30).canonical() }
}

/// Each of a read of its own, so that no analysis says anything about another one's findings.
fn unrelated(readings: &[Reading]) -> impl Iterator<Item = JudgedAnalysis<'_>> {
    readings.iter().map(|reading| {
        let id = reading.answer.analysis_id.as_str();
        JudgedAnalysis {
            rank: AnalysisRank { by_current_rules: true, recorded_at: at(40).datetime(), id },
            read: JudgedRead { source: id, until: "" },
            conclusive_checks: ["check".to_owned()].into(),
        }
    })
}

fn listed(readings: impl IntoIterator<Item = Reading>) -> RankedAnswers {
    let readings: Vec<_> = readings.into_iter().collect();
    worst_first(unrelated(&readings), readings.clone(), &window()).unwrap()
}

pub(super) fn ids(listed: &RankedAnswers) -> Vec<&str> {
    listed.worst.iter().map(|answer| answer.case_id.as_str()).collect()
}

#[test]
fn incidents_and_findings_are_one_list_with_the_worst_first() {
    let found = [
        reading(Kind::Finding, "b", 40.0, [10, 20]),
        reading(Kind::Incident, "c", 90.0, [12, 13]),
        reading(Kind::Finding, "a", 40.0, [10, 20]),
        reading(Kind::Incident, "d", 40.0, [10, 20]),
        reading(Kind::Finding, "e", 40.0, [10, 21]),
    ];
    assert_eq!(ids(&listed(found.clone())), ["c", "e", "d", "a", "b"]);
    assert_eq!(
        listed(found.clone()),
        listed(found.into_iter().rev()),
        "the order in which they were read is no reason"
    );
}

/// As a store sorts its rows. The place of a row says nothing about an answer, so nobody compares it here. It may only
/// decide after everything that an answer has.
fn by_columns(order: &str, one: &Reading, other: &Reading) -> Ordering {
    let kind = |reading: &Reading| serde_json::to_string(&reading.answer.kind).unwrap();
    let compared = order.split(',').map(|part| {
        let (column, direction) = part.split_once(' ').unwrap();
        let (left, right) = (&one.answer, &other.answer);
        let ascending = match column {
            "Score" => left.score.total_cmp(&right.score),
            "SeenUntil" | "EndedAt" => left.seen_until.cmp(&right.seen_until),
            "Kind" => kind(one).cmp(&kind(other)),
            "CaseId" => left.case_id.cmp(&right.case_id),
            "Revision" => one.revision().cmp(&other.revision()),
            "AnalysisId" => left.analysis_id.cmp(&right.analysis_id),
            "RangeId" | "RowOrdinal" => Ordering::Equal,
            _ => panic!("no answer has {column}"),
        };
        match direction {
            "asc" => ascending,
            "desc" => ascending.reverse(),
            _ => panic!("{direction} is no direction"),
        }
    });
    compared.fold(Ordering::Equal, Ordering::then)
}

#[test]
fn the_stores_sort_answers_as_every_other_list_does() {
    let mut readings = Vec::new();
    for (kind, case_id) in [(Kind::Finding, "a"), (Kind::Finding, "b"), (Kind::Incident, "a"), (Kind::Incident, "b")] {
        for (score, until) in [(40.0, 20), (40.0, 21), (90.0, 20)] {
            readings.push(reading(kind, case_id, score, [10, until]));
        }
    }
    for one in &readings {
        for other in &readings {
            let expected = one.answer.compare(&other.answer);
            assert_eq!(by_columns(WORST_FIRST, one, other), expected, "{one:?} {other:?}");
        }
    }

    // One finding, and one incident with a first and a second answer. Two analyses of each say exactly the same.
    let about = |kind| {
        let mut about = Vec::from_iter(readings.iter().filter(|one| one.answer.kind == kind).take(3).cloned());
        let mut twin = about[0].clone();
        twin.answer.analysis_id = "analysis-of-another-read".into();
        about.push(twin);
        about
    };
    let mut incident = about(Kind::Incident);
    let second = Basis::Revision(EpisodeRevision::try_from(Counter::new(2)).unwrap());
    incident.extend(about(Kind::Incident).into_iter().map(|reading| Reading { basis: second.clone(), ..reading }));
    for case in [about(Kind::Finding), incident] {
        for (place, one) in case.iter().enumerate() {
            for (other_place, other) in case.iter().enumerate() {
                let order = by_columns(NEWEST_FIRST, one, other);
                assert_eq!(order, newest(other, one), "{one:?} {other:?}");
                assert_eq!(order.is_eq(), place == other_place, "everything that an answer has decides: {one:?}");
            }
        }
    }
}

#[test]
fn a_case_is_listed_once_with_its_last_answer_and_all_the_time_it_was_seen() {
    let mut corrected = reading(Kind::Incident, "a", 20.0, [12, 18]);
    corrected.basis = Basis::Revision(EpisodeRevision::try_from(Counter::new(2)).unwrap());
    let first = reading(Kind::Incident, "a", 90.0, [11, 14]);
    for found in [[first.clone(), corrected.clone()], [corrected, first]] {
        let listed = listed(found);
        let [answer] = listed.worst.as_slice() else { panic!("{listed:?}") };
        assert_eq!((answer.score, answer.readings, listed.cases), (20.0, 2, 1));
        assert_eq!((&answer.seen_from, &answer.seen_until), (&at(11), &at(18)));
    }
    let hours = [reading(Kind::Finding, "a", 55.0, [10, 15]), reading(Kind::Finding, "a", 30.0, [15, 20])];
    let listed = listed(hours);
    assert_eq!((listed.worst[0].score, listed.worst[0].readings), (55.0, 2), "its worst hour");
}

/// A later reading with a lower score makes the case longer. It must not make an older answer look newer than it is.
#[test]
fn the_order_in_which_three_readings_arrive_changes_nothing() {
    let of = |kind, seen: [(f64, [u32; 2]); 3]| seen.map(|(score, seen)| reading(kind, "a", score, seen));
    let same_end = |analysis: &str| {
        let mut one = reading(Kind::Finding, "a", 55.0, [10, 20]);
        one.answer.analysis_id = analysis.into();
        one
    };
    for (readings, analysis) in [
        (of(Kind::Finding, [(55.0, [10, 20]), (30.0, [12, 25]), (55.0, [14, 22])]), "analysis-22"),
        (of(Kind::Incident, [(55.0, [10, 20]), (30.0, [12, 25]), (55.0, [14, 22])]), "analysis-22"),
        (["c", "a", "b"].map(same_end), "a"),
    ] {
        let expected = listed(readings.clone());
        let [answer] = expected.worst.as_slice() else { panic!("{expected:?}") };
        assert_eq!((answer.analysis_id.as_str(), answer.readings), (analysis, 3));
        for order in [[0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
            assert_eq!(listed(order.map(|at: usize| readings[at].clone())), expected, "{order:?}");
        }
    }
}

#[test]
fn only_what_was_there_in_the_window_is_listed() {
    let before = |kind, is_open| {
        let mut reading = reading(kind, "a", 50.0, [5, 9]);
        reading.answer.is_open = is_open;
        listed([reading]).cases
    };
    assert_eq!((before(Kind::Incident, true), before(Kind::Incident, false)), (1, 0));
    assert_eq!((before(Kind::Finding, true), before(Kind::Finding, false)), (0, 0));
    let until_the_beginning = |kind| listed([reading(kind, "a", 50.0, [5, 10])]).cases;
    assert_eq!(until_the_beginning(Kind::Incident), 1, "the poll at the beginning still saw it");
    assert_eq!(until_the_beginning(Kind::Finding), 0, "its hour is the one before");
    for kind in [Kind::Incident, Kind::Finding] {
        assert_eq!(listed([reading(kind, "a", 50.0, [5, 35])]).cases, 1, "it was there all the time");
        assert_eq!(listed([reading(kind, "a", 50.0, [29, 35])]).cases, 1);
        assert_eq!(listed([reading(kind, "a", 50.0, [30, 35])]).cases, 0, "the end is the next window");
    }
}

#[test]
fn a_long_list_ends_and_says_how_many_there_are() {
    let many = |n: usize| listed((0..n).map(|at| reading(Kind::Finding, &at.to_string(), at as f64, [10, 20])));
    let full = many(50);
    assert_eq!((full.cases, full.worst.len()), (50, 50));
    let cut = many(51);
    assert_eq!((cut.cases, cut.worst.len()), (51, 50));
    assert_eq!(cut.worst[0].case_id, "50");
}

#[test]
fn a_page_of_a_window_has_the_cases_that_nobody_answers_newer_and_the_times_of_all_analyses() {
    let read = [
        reading(Kind::Finding, "answered-here", 40.0, [20, 21]),
        reading(Kind::Finding, "answered-later", 90.0, [20, 21]),
        reading(Kind::Incident, "answered-here", 10.0, [20, 21]),
    ];
    let page = |answered: &[(&str, Kind)]| {
        let answered = answered.iter().map(|(analysis, kind)| {
            let case_id = "answered-here".to_owned();
            let case = CountedCase { kind: *kind, case_id, seen_from: at(11), seen_until: at(29), readings: 7 };
            ((*analysis).to_owned(), case)
        });
        let answered: Vec<_> = answered.collect();
        of_the_window(unrelated(&read), read.clone(), &window(), CountedPage { cases: 9, answered: &answered }).unwrap()
    };
    let one = page(&[("analysis-21", Kind::Finding)]);
    assert_eq!((one.cases, ids(&one)), (9, vec!["answered-here"]), "the total counts the other pages too");
    let [case] = &one.worst[..] else { panic!("one case") };
    assert_eq!((case.kind, case.readings), (Kind::Finding, 7));
    assert_eq!((case.seen_from.clone(), case.seen_until.clone()), (at(11), at(29)));

    let scores = |page: RankedAnswers| page.worst.iter().map(|case| case.score).collect::<Vec<_>>();
    let both = page(&[("analysis-21", Kind::Incident), ("analysis-21", Kind::Finding)]);
    assert_eq!(scores(both), [40.0, 10.0], "the worst first");
    // The page has no analysis with this ID. Of an incident the reader has the revision, whoever analyzed it.
    let elsewhere = page(&[("analysis-20", Kind::Incident), ("analysis-20", Kind::Finding)]);
    assert_eq!(scores(elsewhere), [10.0], "what this analysis found is overruled");
}

#[test]
fn an_hour_that_ended_when_the_window_begins_belongs_to_the_one_before() {
    let found = [
        reading(Kind::Finding, "before", 90.0, [0, 10]),
        reading(Kind::Finding, "reaches in", 80.0, [0, 11]),
        reading(Kind::Finding, "a moment", 70.0, [10, 10]),
        reading(Kind::Finding, "the last one", 60.0, [20, 30]),
        reading(Kind::Finding, "after", 50.0, [30, 40]),
        reading(Kind::Finding, "a moment too late", 40.0, [30, 30]),
    ];
    assert_eq!(ids(&listed(found)), ["reaches in", "a moment", "the last one"]);
}

/// The analysis on this page saw all of them end at the same time. Another page saw the last one later.
#[test]
fn a_page_is_cut_only_after_the_other_pages_were_counted() {
    let read: Vec<_> =
        (0..=MOST_ANSWERS).map(|at| reading(Kind::Finding, &format!("{at:02}"), 90.0, [20, 21])).collect();
    let last = format!("{MOST_ANSWERS:02}");
    let answered = read.iter().map(|Reading { answer, .. }| {
        let seen_until = if answer.case_id == last { at(29) } else { answer.seen_until.clone() };
        let (kind, case_id, seen_from) = (answer.kind, answer.case_id.clone(), answer.seen_from.clone());
        (answer.analysis_id.clone(), CountedCase { kind, case_id, seen_from, seen_until, readings: 1 })
    });
    let answered: Vec<_> = answered.collect();
    let page = CountedPage { cases: 51, answered: &answered };
    let listed = of_the_window(unrelated(&read), read.clone(), &window(), page).unwrap();
    assert_eq!((listed.cases, listed.worst.len()), (51, MOST_ANSWERS));
    assert_eq!(listed.worst[0].case_id, last, "it was seen last");
}

#[test]
fn an_incident_that_another_page_still_saw_in_the_window_is_listed() {
    let mut ended = reading(Kind::Incident, "a", 90.0, [5, 9]);
    ended.answer.is_open = false;
    let page = |until| {
        let seen = CountedCase {
            kind: Kind::Incident,
            case_id: "a".into(),
            seen_from: at(5),
            seen_until: at(until),
            readings: 2,
        };
        let answered = [(ended.answer.analysis_id.clone(), seen)];
        let page = CountedPage { cases: 1, answered: &answered };
        of_the_window(unrelated(std::slice::from_ref(&ended)), [ended.clone()], &window(), page).unwrap().worst.len()
    };
    assert_eq!((page(9), page(12)), (0, 1));
}

#[test]
fn the_readers_rules_must_match_both_the_build_and_rules_version() {
    let source = crate::analytical::test_support::diagnosis();
    let mut rules = super::AnalysisRules { analyzer: source.analyzer.clone(), version: source.rules_version.clone() };
    assert!(rules.made(&source));
    rules.version.push_str("-next");
    assert!(!rules.made(&source));
    rules.version = source.rules_version.clone();
    rules.analyzer.revision = Some("different-build".into());
    assert!(!rules.made(&source));
}
