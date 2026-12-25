use super::{MOST_ANSWERS, Reading, worst_first};
use culprit_model::{Counter, UtcInstant, derived_diagnosis::DerivedAttributionStatus, finding::Confidence};
use culprit_protocol::{
    EpisodeRevision, PublishedResourceWindow,
    derived_diagnosis::{DerivedAnswerKind as Kind, RankedAnswer, RankedAnswers},
};

fn at(minute: u32) -> UtcInstant {
    UtcInstant::parse(&format!("2026-11-13T11:{minute:02}:00Z")).unwrap()
}

/// Of the analysis with the same number as the minute until which it looked.
fn reading(kind: Kind, case_id: &str, score: f64, seen: [u32; 2]) -> Reading {
    Reading {
        revision: (kind == Kind::Incident).then_some(EpisodeRevision::FIRST),
        answer: RankedAnswer {
            kind,
            case_id: case_id.into(),
            analysis_id: format!("analysis-{}", seen[1]),
            title: String::new(),
            headline: None,
            statement: None,
            sql: None,
            status: DerivedAttributionStatus::Unestablished,
            confidence: Confidence::Low,
            score,
            action: None,
            is_open: false,
            seen_from: at(seen[0]),
            seen_until: at(seen[1]),
            readings: 1,
        },
    }
}

/// From minute 10 to minute 30.
fn listed(readings: impl IntoIterator<Item = Reading>) -> RankedAnswers {
    let window = PublishedResourceWindow { from: at(10).canonical().into(), until: at(30).canonical().into() };
    worst_first(readings, &window).unwrap()
}

fn ids(listed: &RankedAnswers) -> Vec<&str> {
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

#[test]
fn a_case_is_listed_once_with_its_last_answer_and_all_the_time_it_was_seen() {
    let mut corrected = reading(Kind::Incident, "a", 20.0, [12, 18]);
    corrected.revision = Some(EpisodeRevision::try_from(Counter::new(2)).unwrap());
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

#[test]
fn only_what_was_there_in_the_window_is_listed() {
    let before = |kind, is_open| {
        let mut reading = reading(kind, "a", 50.0, [5, 9]);
        reading.answer.is_open = is_open;
        listed([reading]).cases
    };
    assert_eq!((before(Kind::Incident, true), before(Kind::Incident, false)), (1, 0));
    assert_eq!((before(Kind::Finding, true), before(Kind::Finding, false)), (0, 0));
    for kind in [Kind::Incident, Kind::Finding] {
        assert_eq!(listed([reading(kind, "a", 50.0, [5, 10])]).cases, 1, "it was still there at the beginning");
        assert_eq!(listed([reading(kind, "a", 50.0, [29, 35])]).cases, 1);
        assert_eq!(listed([reading(kind, "a", 50.0, [30, 35])]).cases, 0, "the end is the next window");
    }
}

#[test]
fn a_long_list_ends_and_says_how_many_there_are() {
    let many = |n: usize| listed((0..n).map(|at| reading(Kind::Finding, &at.to_string(), at as f64, [10, 20])));
    let full = many(MOST_ANSWERS);
    assert_eq!((full.cases as usize, full.worst.len()), (MOST_ANSWERS, MOST_ANSWERS));
    let cut = many(MOST_ANSWERS + 1);
    assert_eq!((cut.cases as usize, cut.worst.len()), (MOST_ANSWERS + 1, MOST_ANSWERS));
    assert_eq!(cut.worst[0].case_id, MOST_ANSWERS.to_string());
}
