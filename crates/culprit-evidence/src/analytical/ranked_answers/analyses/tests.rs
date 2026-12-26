use super::{AnalysisRank, JudgedAnalysis, JudgedRead, SHOWN_FIRST};
use crate::analytical::ranked_answers::{
    Basis, Reading,
    tests::{at, ids, reading, window},
    worst_first,
};
use culprit_protocol::derived_diagnosis::{DerivedAnswerKind as Kind, RankedAnswers};
use std::cmp::Ordering;

/// One analysis of the read `read`, made at minute `recorded`, with the scores of the cases that it found. `judged` are the
/// checks that could find something, and each case is named by its check.
#[derive(Clone, Copy)]
struct Made {
    id: &'static str,
    by_current_rules: bool,
    recorded: u32,
    read: &'static str,
    judged: &'static [&'static str],
    found: &'static [(&'static str, f64)],
}

const OLD: Made = Made {
    id: "old",
    by_current_rules: false,
    recorded: 31,
    read: "10:00",
    judged: &["a", "b"],
    found: &[("a", 90.0)],
};
const NEW: Made =
    Made { id: "new", by_current_rules: true, recorded: 41, read: "10:00", judged: &["a", "b"], found: &[] };

/// Whatever the order is in which they arrive.
fn listed(made: &[Made]) -> RankedAnswers {
    let of = |made: &[Made]| {
        let analyses = made.iter().map(|one| JudgedAnalysis {
            rank: AnalysisRank {
                by_current_rules: one.by_current_rules,
                recorded_at: at(one.recorded).datetime(),
                id: one.id,
            },
            read: JudgedRead { source: "history", until: one.read },
            conclusive_checks: one.judged.iter().map(|check| (*check).to_owned()).collect(),
        });
        let found = made.iter().flat_map(|one| {
            one.found.iter().map(|(check, score)| {
                let mut found = reading(Kind::Finding, check, *score, [10, 20]);
                found.basis = Basis::Check((*check).into());
                found.answer.analysis_id = one.id.into();
                found
            })
        });
        worst_first(analyses, found.collect::<Vec<Reading>>(), &window()).unwrap()
    };
    let listed = of(made);
    let backwards: Vec<_> = made.iter().rev().copied().collect();
    assert_eq!(of(&backwards), listed, "the order in which they arrive says nothing");
    listed
}

/// Which analysis has the answer about each case, its score, and in how many reads the case was found.
fn told(listed: &RankedAnswers) -> Vec<(&str, &str, f64, u32)> {
    let told = listed.worst.iter();
    told.map(|answer| (answer.case_id.as_str(), answer.analysis_id.as_str(), answer.score, answer.readings)).collect()
}

/// A query that begins with the findings never sees the analysis that found nothing.
#[test]
fn what_new_rules_no_longer_find_is_gone() {
    assert_eq!(ids(&listed(&[OLD])), ["a"]);
    assert_eq!(listed(&[OLD, NEW]).cases, 0);
    // The reader's own rules count, also if the other analysis is made or arrives later.
    assert_eq!(listed(&[NEW, Made { recorded: 51, ..OLD }]).cases, 0);
    // Without them the newest counts.
    assert_eq!(listed(&[OLD, Made { by_current_rules: false, ..NEW }]).cases, 0);
}

#[test]
fn what_both_find_is_counted_once_with_the_answer_of_the_new_rules() {
    let new = Made { found: &[("a", 40.0)], ..NEW };
    assert_eq!(told(&listed(&[OLD, new])), [("a", "new", 40.0, 1)]);
}

/// What the old rules compared with can be gone when the new ones analyze the same read.
#[test]
fn a_check_that_could_not_be_judged_again_keeps_its_older_answer() {
    let old = Made { found: &[("a", 90.0), ("b", 50.0)], ..OLD };
    assert_eq!(told(&listed(&[old, Made { judged: &["b"], ..NEW }])), [("a", "old", 90.0, 1)]);
    assert_eq!(ids(&listed(&[old, Made { judged: &[], ..NEW }])), ["a", "b"], "and so for each check by itself");
    // The third one judged it, so the second one's silence doesn't matter.
    let later = Made { id: "last", recorded: 51, ..NEW };
    assert_eq!(ids(&listed(&[old, Made { judged: &[], ..NEW }, Made { judged: &["a"], ..later }])), ["b"]);
}

/// Then what it lists is there, but it doesn't say that nothing else is.
#[test]
fn a_check_that_saw_only_a_part_adds_to_the_older_answers() {
    let old = Made { found: &[("a", 90.0), ("b", 50.0)], ..OLD };
    let part = Made { judged: &[], found: &[("a", 40.0)], ..NEW };
    assert_eq!(told(&listed(&[old, part])), [("b", "old", 50.0, 1), ("a", "new", 40.0, 1)]);
}

/// The one in the middle judged the check. So what the oldest one found is gone, and its own finding stays, although the
/// newest one saw only a part and doesn't list it.
#[test]
fn a_newer_analysis_that_saw_only_a_part_doesnt_bring_back_what_a_full_one_overruled() {
    let oldest = Made { found: &[("a", 90.0)], ..OLD };
    let full = Made { id: "full", found: &[("b", 50.0)], ..NEW };
    let part = Made { id: "part", recorded: 51, judged: &[], ..NEW };
    assert_eq!(told(&listed(&[oldest, full, part])), [("b", "full", 50.0, 1)]);
}

#[test]
fn an_analysis_says_nothing_about_another_read() {
    let next = Made { read: "11:00", ..NEW };
    assert_eq!(ids(&listed(&[OLD, next])), ["a"]);
    let again = Made { found: &[("a", 40.0)], ..next };
    assert_eq!(told(&listed(&[OLD, again])), [("a", "old", 90.0, 2)], "its worst hour, and it was found in both");
}

#[test]
fn an_analysis_that_was_delivered_twice_doesnt_overrule_itself() {
    let again = Made { recorded: 33, ..OLD };
    assert_eq!(told(&listed(&[OLD, again])), [("a", "old", 90.0, 1)]);
}

/// Each analysis has all incidents of its read. One is missing only if there was no room for it.
#[test]
fn an_incident_stays_although_a_newer_analysis_doesnt_have_it() {
    let analyses = [OLD, NEW].map(|made| JudgedAnalysis {
        rank: AnalysisRank { by_current_rules: true, recorded_at: at(made.recorded).datetime(), id: made.id },
        read: JudgedRead { source: "activity", until: made.read },
        conclusive_checks: Default::default(),
    });
    let mut incident = reading(Kind::Incident, "chain", 70.0, [12, 14]);
    incident.answer.analysis_id = "old".into();
    assert_eq!(told(&worst_first(analyses, [incident], &window()).unwrap()), [("chain", "old", 70.0, 1)]);
}

#[test]
fn a_finding_without_its_analysis_is_an_error() {
    let found = reading(Kind::Finding, "a", 40.0, [10, 20]);
    assert!(worst_first([], [found], &window()).is_err());
}

/// The stores sort by these columns, and the reader by the order of [`AnalysisRank`].
#[test]
fn the_stores_sort_the_analyses_as_the_reader_does() {
    let mut ranks = Vec::new();
    for by_current_rules in [false, true] {
        for recorded in [1, 2] {
            let recorded_at = at(recorded).datetime();
            ranks.extend(["a", "b"].map(|id| AnalysisRank { by_current_rules, recorded_at, id }));
        }
    }
    let by_columns = |one: &AnalysisRank<'_>, other: &AnalysisRank<'_>| {
        let compared = SHOWN_FIRST.split(',').map(|column| match column {
            "ConfiguredRules desc" => other.by_current_rules.cmp(&one.by_current_rules),
            "RecordedAt desc" => other.recorded_at.cmp(&one.recorded_at),
            "AnalysisId desc" => other.id.cmp(one.id),
            _ => panic!("{column} has no counterpart in the reader"),
        });
        compared.fold(Ordering::Equal, Ordering::then)
    };
    for one in &ranks {
        for other in &ranks {
            assert_eq!(by_columns(one, other), other.cmp(one), "{one:?} {other:?}");
        }
    }
}
