//! Which finding counts if several analyses tell of the same read or the same case. Both stores choose from the same
//! publications, and the reader has to choose the same.
use super::arrivals::{Row, Rules, key};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_evidence::analytical::ranked_answers::{
    AnalysisRank, Basis, JudgedAnalysis, JudgedRead, Reading, worst_first,
};
use culprit_model::{UtcInstant, derived_diagnosis::DerivedAttributionStatus, finding::Confidence};
use culprit_protocol::{
    PublishedResourceWindow,
    derived_diagnosis::{DerivedAnswerKind, RankedAnswer},
};

/// So many minutes before the cases begin, every read ended.
const READ_ENDED: u32 = 60;

/// One analysis. The findings are named by their check, each with its score.
#[derive(Clone, Copy)]
struct Made {
    /// Its ID begins with this digit. The ID of its range begins with the opposite one, so the two never sort alike.
    id: u8,
    is_current: bool,
    /// So many minutes after its read.
    recorded: u32,
    read: &'static str,
    /// The checks that could find something.
    judged: &'static [&'static str],
    found: &'static [(&'static str, u32)],
    deliveries: u8,
}
const OLD: Made = Made {
    id: 5,
    is_current: false,
    recorded: 1,
    read: "history",
    judged: &["a", "b"],
    found: &[("a", 90), ("b", 50)],
    deliveries: 1,
};
const NEW: Made = Made { id: 2, is_current: true, recorded: 10, found: &[], ..OLD };

struct Case {
    database: &'static str,
    made: Vec<Made>,
    /// The findings that count, the worst first: the check, the analysis that has the answer, and in how many reads it was.
    counting: &'static [(&'static str, u8, u32)],
}

fn cases() -> [Case; 8] {
    [
        Case { database: "the new rules no longer find it", made: vec![OLD, NEW], counting: &[] },
        Case {
            database: "both find it",
            made: vec![OLD, Made { found: &[("a", 40)], ..NEW }],
            counting: &[("a", NEW.id, 1)],
        },
        Case {
            database: "the new rules could judge one of two checks",
            made: vec![OLD, Made { judged: &["b"], ..NEW }],
            counting: &[("a", OLD.id, 1)],
        },
        Case {
            database: "no analysis is by the new rules",
            made: vec![OLD, Made { is_current: false, found: &[("b", 40)], ..NEW }],
            counting: &[("b", NEW.id, 1)],
        },
        Case {
            database: "the last analysis saw only a part",
            made: vec![
                Made { found: &[("a", 90)], ..OLD },
                Made { found: &[("b", 50)], ..NEW },
                Made { id: 7, recorded: 20, judged: &[], ..NEW },
            ],
            counting: &[("b", NEW.id, 1)],
        },
        Case {
            database: "another read has nothing",
            made: vec![OLD, Made { read: "activity", ..NEW }],
            counting: &[("a", OLD.id, 1), ("b", OLD.id, 1)],
        },
        Case {
            // Nothing else decides, so the ID of the analysis has to. The order of the ranges is the opposite one.
            database: "two reads say exactly the same",
            made: [("history", 6), ("activity", 3)]
                .map(|(read, id)| Made { id, read, found: &[("a", 90)], ..NEW })
                .into(),
            counting: &[("a", 3, 2)],
        },
        Case {
            database: "one analysis was delivered twice",
            made: vec![Made { deliveries: 2, ..OLD }],
            counting: &[("a", OLD.id, 1), ("b", OLD.id, 1)],
        },
    ]
}

impl Case {
    fn analysis_id(&self, id: u8) -> String {
        begins_with(id, &["analysis", self.database, &id.to_string()])
    }
    fn case_id(&self, check: &str) -> String {
        key(&["case", self.database, check])
    }
    fn rows(&self, made: &Made, delivery: u8) -> Vec<Row> {
        let range_id =
            begins_with(15 - made.id, &["range", self.database, &made.id.to_string(), &delivery.to_string()]);
        let row = |place: usize, found: Option<&(&'static str, u32)>| {
            let (check, score) = found.copied().unwrap_or_default();
            Row {
                range_id: range_id.clone(),
                analysis_id: self.analysis_id(made.id),
                place,
                cases: made.found.len(),
                resource_id: key(&["database", self.database]),
                alias: self.database,
                judged_source_id: key(&["scope", self.database, made.read]),
                read_ended: READ_ENDED,
                recorded: READ_ENDED - made.recorded,
                conclusive_checks: made.judged,
                case_id: self.case_id(check),
                check,
                revision: 1,
                lifecycle: "active",
                goes_on_in: String::new(),
                seen: [READ_ENDED; 2],
                rules: if made.is_current { Rules::Current } else { Rules::Others },
                score,
                severity: "high",
                is_whole: true,
                has_incident: false,
                has_finding: found.is_some(),
            }
        };
        // Also an analysis that found nothing is published.
        if made.found.is_empty() {
            return vec![row(1, None)];
        }
        (1..).zip(made.found).map(|(place, found)| row(place, Some(found))).collect()
    }

    /// What the reader answers from the same analyses.
    fn read(&self) -> Vec<Counting> {
        let began = DateTime::<Utc>::UNIX_EPOCH + TimeDelta::days(20_000);
        let before = |minutes: u32| UtcInstant::from_datetime(began - TimeDelta::minutes(minutes.into())).unwrap();
        let ids: Vec<_> = self.made.iter().map(|made| self.analysis_id(made.id)).collect();
        let analyses = self.made.iter().zip(&ids).map(|(made, id)| JudgedAnalysis {
            rank: AnalysisRank {
                by_current_rules: made.is_current,
                recorded_at: before(READ_ENDED - made.recorded).datetime(),
                id,
            },
            read: JudgedRead { source: made.read, until: "the same end" },
            conclusive_checks: made.judged.iter().map(|check| (*check).to_owned()).collect(),
        });
        let found = self.made.iter().zip(&ids).flat_map(|(made, id)| {
            made.found.iter().map(|(check, score)| Reading {
                basis: Basis::Check((*check).into()),
                answer: RankedAnswer {
                    kind: DerivedAnswerKind::Finding,
                    case_id: self.case_id(check),
                    analysis_id: id.clone(),
                    title: String::new(),
                    headline: None,
                    statements: None,
                    status: DerivedAttributionStatus::Unestablished,
                    confidence: Confidence::Low,
                    score: f64::from(*score),
                    action: None,
                    is_open: true,
                    moments: None,
                    seen_from: before(READ_ENDED + 60),
                    seen_until: before(READ_ENDED),
                    readings: 1,
                },
            })
        });
        let window = PublishedResourceWindow { from: before(24 * 60).into_string(), until: before(0).into_string() };
        let answers = worst_first(analyses, found, &window).unwrap().worst;
        answers.into_iter().map(|answer| (answer.case_id, answer.analysis_id, answer.readings.into())).collect()
    }
}

fn begins_with(digit: u8, parts: &[&str]) -> String {
    format!("{digit:x}{}", &key(parts)[1..])
}

/// Everything that is published before anybody asks.
pub fn published() -> Vec<Row> {
    let cases = cases();
    let made = cases.iter().flat_map(|case| case.made.iter().map(move |made| (case, made)));
    made.flat_map(|(case, made)| (1..=made.deliveries).flat_map(|delivery| case.rows(made, delivery))).collect()
}

/// The databases that a store is asked about.
pub fn databases() -> Vec<&'static str> {
    cases().iter().map(|case| case.database).collect()
}

/// A case, the analysis that has the answer about it, and in how many reads it was found.
pub type Counting = (String, String, u64);

/// What the answer view says about a database, in the order of its ranks.
pub fn assert_counting(database: &str, answers: &[Counting]) {
    let case = of(database);
    let written = case.counting.iter();
    let written = written.map(|(check, id, reads)| (case.case_id(check), case.analysis_id(*id), u64::from(*reads)));
    let written = written.collect::<Vec<_>>();
    assert_eq!(case.read(), written, "{database}: the reader");
    assert_eq!(answers, written, "{database}: the store");
}

/// Which cases another list names. It leaves out the same findings.
pub fn assert_listed(database: &str, list: &str, mut listed: Vec<String>) {
    let case = of(database);
    let mut counting = case.counting.iter().map(|(check, ..)| case.case_id(check)).collect::<Vec<_>>();
    counting.sort();
    listed.sort();
    assert_eq!(listed, counting, "{database}: {list}");
}

fn of(database: &str) -> Case {
    cases().into_iter().find(|case| case.database == database).unwrap()
}
