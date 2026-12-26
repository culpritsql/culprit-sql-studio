//! What the alerts tell, by when the analyses arrived in the warehouse. Both stores calculate it from the same deliveries,
//! which arrive in two steps, so the cases are rows and not whole captures.
use culprit_evidence::analytical::ranked_answers::MOST_NEW_CASES;
use culprit_model::plan::digest;

pub const STEPS: usize = 2;

/// One analysis with an incident and a finding of the same case. It judged a read that ended so many minutes before the
/// cases begin.
#[derive(Clone, Copy)]
struct Delivery {
    case: &'static str,
    read_ended: u32,
    revision: u32,
    is_over: bool,
    rules: Rules,
    score: u32,
}
#[derive(Clone, Copy, PartialEq)]
pub enum Rules {
    Current,
    /// Another version of the rules, which wrote into the same tables.
    Others,
    /// The version of Culprit before an update. The views don't show what it wrote any more.
    BeforeTheUpdate,
}
const FOUND: Delivery =
    Delivery { case: "a", read_ended: 90, revision: 1, is_over: false, rules: Rules::Current, score: 50 };

/// What an alert tells after a step: the names of the cases, the worst first, and how many there are in all.
#[derive(Clone, Copy)]
struct Told {
    incidents: &'static [&'static str],
    findings: &'static [&'static str],
    cases: u32,
}
const NOTHING: Told = Told { incidents: &[], findings: &[], cases: 0 };
const ONE: Told = Told { incidents: &["a"], findings: &["a"], cases: 1 };

struct Case {
    database: &'static str,
    steps: [Vec<Delivery>; STEPS],
    told: [Told; STEPS],
}

const MANY: [&str; 12] = ["l", "k", "j", "i", "h", "g", "f", "e", "d", "c", "b", "a"];

fn cases() -> Vec<Case> {
    let hour = |case, read_ended, score| Delivery { case, read_ended, score, ..FOUND };
    let many = MANY.iter().zip(1..).map(|(case, place)| hour(*case, 60 + place, 100 - place));
    vec![
        Case { database: "an hour that ended long ago", steps: [vec![FOUND], vec![]], told: [ONE, NOTHING] },
        Case {
            database: "judged again by other rules",
            steps: [vec![Delivery { rules: Rules::Others, ..FOUND }], vec![FOUND]],
            told: [ONE, NOTHING],
        },
        Case {
            database: "judged again after an update",
            steps: [vec![Delivery { rules: Rules::BeforeTheUpdate, ..FOUND }], vec![FOUND]],
            told: [NOTHING, NOTHING],
        },
        Case { database: "delivered twice", steps: [vec![FOUND], vec![FOUND]], told: [ONE, NOTHING] },
        Case {
            database: "an outage of three hours",
            steps: [vec![], vec![hour("a", 180, 10), hour("b", 120, 20), hour("c", 60, 30)]],
            told: [NOTHING, Told { incidents: &["c", "b", "a"], findings: &["c", "b", "a"], cases: 3 }],
        },
        Case {
            database: "an update during an outage",
            steps: [
                vec![Delivery { rules: Rules::BeforeTheUpdate, ..hour("a", 180, 10) }],
                vec![hour("a", 180, 10), hour("b", 120, 20), hour("c", 60, 30)],
            ],
            told: [NOTHING, Told { incidents: &["c", "b"], findings: &["c", "b"], cases: 2 }],
        },
        Case {
            database: "began and ended during an outage",
            steps: [vec![], vec![FOUND, Delivery { read_ended: 60, revision: 2, is_over: true, ..FOUND }]],
            told: [NOTHING, ONE],
        },
        Case {
            // The finding is about another hour, so it's new. The incident is the one that is already known.
            database: "an incident that goes on",
            steps: [vec![FOUND], vec![Delivery { read_ended: 60, revision: 2, ..FOUND }]],
            told: [ONE, Told { incidents: &[], ..ONE }],
        },
        Case {
            database: "many at once",
            steps: [vec![], many.collect()],
            told: [NOTHING, Told { incidents: &MANY, findings: &MANY, cases: 12 }],
        },
    ]
}

/// What a store copies from one published analysis, and what it writes instead.
pub struct Row {
    pub range_id: String,
    pub resource_id: String,
    pub alias: &'static str,
    pub judged_source_id: String,
    pub read_ended: u32,
    pub case_id: String,
    pub revision: u32,
    pub lifecycle: &'static str,
    pub rules: Rules,
    pub score: u32,
}

fn key(parts: &[&str]) -> String {
    digest(parts.join("/").as_bytes()).to_string()
}

/// All rows that arrive in a step.
pub fn arriving(step: usize) -> Vec<Row> {
    let mut rows = Vec::new();
    for case in cases() {
        for delivery in &case.steps[step] {
            let rules = match delivery.rules {
                Rules::Current => "current",
                Rules::Others => "others",
                Rules::BeforeTheUpdate => "before",
            };
            rows.push(Row {
                range_id: key(&["analysis", case.database, &delivery.read_ended.to_string(), rules]),
                resource_id: key(&["database", case.database]),
                alias: case.database,
                judged_source_id: key(&["scope", case.database]),
                read_ended: delivery.read_ended,
                case_id: key(&["case", case.database, delivery.case]),
                revision: delivery.revision,
                lifecycle: if delivery.is_over { "resolved" } else { "active" },
                rules: delivery.rules,
                score: delivery.score,
            });
        }
    }
    rows
}

#[derive(Clone, Copy, Debug)]
pub enum Alert {
    Incidents,
    Findings,
}

/// The databases whose alerts a store asks for.
pub fn databases() -> Vec<&'static str> {
    cases().iter().map(|case| case.database).collect()
}

/// What an alert says about a database after a step, in the order of its ranks: the case and how many there are in all.
pub fn assert_told(database: &str, step: usize, alert: Alert, answers: &[(String, u64)]) {
    let case = cases().into_iter().find(|case| case.database == database).unwrap();
    let told = case.told[step];
    let names = match alert {
        Alert::Incidents => told.incidents,
        Alert::Findings => told.findings,
    };
    let expected = names.iter().take(MOST_NEW_CASES);
    let expected = expected.map(|name| (key(&["case", database, name]), u64::from(told.cases))).collect::<Vec<_>>();
    assert_eq!(answers, expected, "{database}, step {step}: {alert:?}");
}

/// What the dashboard's alarm says about all incidents of the cases and `others`: how many have an alarm of their own, and
/// how many the last one counts.
pub fn alarms(others: usize) -> (usize, usize) {
    let new = cases().iter().flat_map(|case| case.told).map(|told| told.incidents.len()).sum::<usize>() + others;
    (MOST_NEW_CASES, new - MOST_NEW_CASES)
}

/// The incident that was already over when it arrived, as its database, and since when and until when it went on, in
/// minutes before the cases begin.
pub const OVER: (&str, u32, u32) = ("began and ended during an outage", BEGAN, 60);
/// Every incident of the cases began at the same time.
pub const BEGAN: u32 = 200;

#[test]
fn an_analysis_of_the_cases_keeps_its_range_when_it_arrives_again() {
    let [first, second] = [0, 1].map(|step| arriving(step).into_iter().map(|row| row.range_id).collect::<Vec<_>>());
    assert_eq!(first.iter().filter(|range| second.contains(range)).count(), 1, "only the one that is delivered twice");
}
