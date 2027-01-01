//! What the alerts tell, by when an incident, a finding or a deadlock arrived in the warehouse for the first time. Both
//! stores calculate it from the same deliveries, which arrive in two steps, so the cases are rows and not whole captures.
use culprit_evidence::analytical::{arrivals::NEWS_HOURS, ranked_answers::MOST_NEW_CASES};
use culprit_model::plan::digest;

pub const STEPS: usize = 2;

/// An incident and a finding of the same case, from the analysis of a read that ended so many minutes before the cases
/// begin. Several of one read by the same rules belong to one analysis.
#[derive(Clone, Copy)]
struct Delivery {
    case: &'static str,
    read_ended: u32,
    revision: u32,
    state: State,
    rules: Rules,
    score: u32,
    severity: &'static str,
    /// Whether the analysis had all inputs that it chose.
    is_whole: bool,
    shows: Shows,
    copies: Copies,
    /// The incident that follows this one from here on: the case `a` of that database.
    goes_on_at: Option<&'static str>,
}
/// Whether the views can show what was written.
#[derive(Clone, Copy, PartialEq)]
enum Copies {
    Good,
    /// Each row is there twice, with another score. Nobody knows which one is right.
    Contradicting,
    /// The publication promises one row more than what arrived.
    WithRowsMissing,
}
/// How the incident stands.
#[derive(Clone, Copy)]
enum State {
    GoesOn,
    Over,
    /// It has no length. It happened at these times, in minutes before the cases begin: the first and the last one.
    Happened(u32, u32),
}
#[derive(Clone, Copy)]
enum Shows {
    Both,
    Incident,
    Finding,
    /// It couldn't see the case. That says nothing about a later analysis of the same read.
    Neither,
}
#[derive(Clone, Copy, PartialEq)]
pub enum Rules {
    Current,
    /// Another version of the rules, which wrote into the same tables.
    Others,
    /// A different contract and schema. Its copies cannot suppress an alert in this archive.
    ForeignArchive,
}
const FOUND: Delivery = Delivery {
    case: "a",
    read_ended: 90,
    revision: 1,
    state: State::GoesOn,
    rules: Rules::Current,
    score: 50,
    severity: "high",
    is_whole: true,
    shows: Shows::Both,
    copies: Copies::Good,
    goes_on_at: None,
};
/// Older than what an alert still tells about a finding, or about something that was over in a moment.
const TOO_OLD: u32 = NEWS_HOURS * 60 + 60;

/// What an alert tells after a step: the names of the cases, the worst first, and how many there are in all.
#[derive(Clone, Copy)]
struct Told {
    incidents: &'static [&'static str],
    findings: &'static [&'static str],
    cases: u32,
}
const NOTHING: Told = Told { incidents: &[], findings: &[], cases: 0 };
const ONE: Told = Told { incidents: &["a"], findings: &["a"], cases: 1 };
const INCIDENT: Told = Told { findings: &[], ..ONE };
const FINDING: Told = Told { incidents: &[], ..ONE };

struct Case {
    database: &'static str,
    steps: [Vec<Delivery>; STEPS],
    told: [Told; STEPS],
}

const MANY: [&str; 12] = ["l", "k", "j", "i", "h", "g", "f", "e", "d", "c", "b", "a"];

fn cases() -> Vec<Case> {
    let hour = |case, read_ended, score| Delivery { case, read_ended, score, ..FOUND };
    let finding = |read_ended, severity| Delivery { read_ended, severity, shows: Shows::Finding, ..FOUND };
    let moment = |revision, read_ended, first, last| Delivery {
        read_ended,
        revision,
        state: State::Happened(first, last),
        shows: Shows::Incident,
        ..FOUND
    };
    let incident = |read_ended| Delivery { read_ended, shows: Shows::Incident, ..FOUND };
    let goes_on =
        |read_ended, at| Delivery { revision: 2, state: State::Over, goes_on_at: Some(at), ..incident(read_ended) };
    let many = MANY.iter().zip(1..).map(|(case, place)| hour(*case, 60 + place, 100 - place));
    vec![
        Case { database: "an hour that ended long ago", steps: [vec![FOUND], vec![]], told: [ONE, NOTHING] },
        Case {
            database: REANALYZED,
            steps: [vec![Delivery { rules: Rules::Others, ..FOUND }], vec![FOUND]],
            told: [ONE, NOTHING],
        },
        Case {
            database: "the same case from a different archive",
            steps: [vec![Delivery { rules: Rules::ForeignArchive, ..FOUND }], vec![FOUND]],
            told: [NOTHING, ONE],
        },
        Case {
            database: "three cases in one read",
            steps: [vec![hour("a", 90, 10), hour("b", 90, 20), hour("c", 90, 30)], vec![]],
            told: [Told { incidents: &["c", "b", "a"], findings: &["c", "b", "a"], cases: 3 }, NOTHING],
        },
        Case { database: "delivered twice", steps: [vec![FOUND], vec![FOUND]], told: [ONE, NOTHING] },
        Case {
            database: "an outage of three hours",
            steps: [vec![], vec![hour("a", 180, 10), hour("b", 120, 20), hour("c", 60, 30)]],
            told: [NOTHING, Told { incidents: &["c", "b", "a"], findings: &["c", "b", "a"], cases: 3 }],
        },
        Case {
            database: "a different archive reported one case during an outage",
            steps: [
                vec![Delivery { rules: Rules::ForeignArchive, ..hour("a", 180, 10) }],
                vec![hour("a", 180, 10), hour("b", 120, 20), hour("c", 60, 30)],
            ],
            told: [NOTHING, Told { incidents: &["c", "b", "a"], findings: &["c", "b", "a"], cases: 3 }],
        },
        Case {
            database: "began and ended during an outage",
            steps: [vec![], vec![FOUND, Delivery { read_ended: 60, revision: 2, state: State::Over, ..FOUND }]],
            told: [NOTHING, ONE],
        },
        Case {
            database: REVISED,
            steps: [vec![FOUND], vec![Delivery { read_ended: 60, revision: 2, ..FOUND }]],
            told: [ONE, NOTHING],
        },
        Case {
            database: "the first analysis of the read could not see it",
            steps: [vec![Delivery { rules: Rules::Others, shows: Shows::Neither, ..FOUND }], vec![FOUND]],
            told: [NOTHING, ONE],
        },
        Case {
            // An incident is told at once, whatever else was missing. A finding waits for an analysis that had everything.
            database: "the first analysis of the read had only a part",
            steps: [vec![Delivery { rules: Rules::Others, is_whole: false, ..FOUND }], vec![FOUND]],
            told: [INCIDENT, FINDING],
        },
        Case {
            // What no view shows is no arrival. Otherwise the case would never be told.
            database: "the first copies of an analysis contradict each other",
            steps: [vec![Delivery { rules: Rules::Others, copies: Copies::Contradicting, ..FOUND }], vec![FOUND]],
            told: [NOTHING, ONE],
        },
        Case {
            database: "the first analysis of the read arrived without some of its rows",
            steps: [vec![Delivery { rules: Rules::Others, copies: Copies::WithRowsMissing, ..FOUND }], vec![FOUND]],
            told: [NOTHING, ONE],
        },
        Case {
            database: "a finding that gets worse",
            steps: [vec![finding(120, "medium")], vec![finding(60, "high")]],
            told: [NOTHING, FINDING],
        },
        Case {
            // The incident of an old read is told, the finding isn't.
            database: "a read from before yesterday",
            steps: [vec![Delivery { read_ended: TOO_OLD, ..FOUND }], vec![]],
            told: [INCIDENT, NOTHING],
        },
        Case {
            database: "a finding that was too old to be told, and is there again",
            steps: [vec![finding(TOO_OLD, "high")], vec![finding(60, "high")]],
            told: [NOTHING, FINDING],
        },
        Case {
            database: JUST_NOW,
            steps: [vec![Delivery { score: 100, ..moment(1, 1, 2, 2) }], vec![]],
            told: [INCIDENT, NOTHING],
        },
        Case {
            database: "a moment that an outage held back",
            steps: [vec![], vec![moment(1, 60, 180, 180)]],
            told: [NOTHING, INCIDENT],
        },
        Case {
            database: "a moment from before yesterday",
            steps: [vec![moment(1, 60, TOO_OLD, TOO_OLD)], vec![moment(1, 60, TOO_OLD, TOO_OLD)]],
            told: [NOTHING, NOTHING],
        },
        Case {
            database: "a moment that was too old to be told, and comes again",
            steps: [vec![moment(1, 60, TOO_OLD, TOO_OLD)], vec![moment(2, 30, TOO_OLD, 40)]],
            told: [NOTHING, INCIDENT],
        },
        Case {
            database: "a moment that comes again",
            steps: [vec![moment(1, 60, 70, 70)], vec![moment(2, 30, 70, 40)]],
            told: [INCIDENT, NOTHING],
        },
        Case {
            // All copies arrive now. So the first one says that it was in time, although its read ended days ago.
            database: "a moment that comes again days later",
            steps: [vec![moment(1, 3 * TOO_OLD, 3 * TOO_OLD, 60)], vec![moment(2, 30, 3 * TOO_OLD, 40)]],
            told: [INCIDENT, NOTHING],
        },
        Case {
            database: HELD_BACK,
            steps: [
                vec![Delivery { read_ended: 60, revision: 2, shows: Shows::Incident, ..FOUND }],
                vec![Delivery { shows: Shows::Incident, ..FOUND }],
            ],
            told: [NOTHING, INCIDENT],
        },
        // A database sees that its server is short of something, and then the server has an incident of its own. If both
        // arrive together, only the server's is told.
        Case { database: SHORT, steps: [vec![incident(80)], vec![]], told: [INCIDENT, NOTHING] },
        Case {
            database: "a database that is over before anybody was told",
            steps: [vec![incident(90), goes_on(70, SHORT)], vec![]],
            told: [NOTHING, NOTHING],
        },
        Case { database: SHORT_LATER, steps: [vec![], vec![incident(80)]], told: [NOTHING, INCIDENT] },
        Case {
            database: TOLD_FIRST,
            steps: [vec![incident(90)], vec![goes_on(70, SHORT_LATER)]],
            told: [INCIDENT, NOTHING],
        },
        Case {
            database: "many at once",
            steps: [vec![], many.collect()],
            told: [NOTHING, Told { incidents: &MANY, findings: &MANY, cases: 12 }],
        },
    ]
}

const SHORT: &str = "a server that is short of memory";
const SHORT_LATER: &str = "a server that sees it after its database";
const TOLD_FIRST: &str = "a database whose alert is out";

/// Where the cases say that they go on: the two databases and the connections of their servers.
pub fn assert_goes_on(mut told: Vec<(String, String)>) {
    told.sort();
    let mut expected: Vec<_> = cases()
        .iter()
        .flat_map(|case| case.steps.iter().flatten().map(|delivery| (case.database, delivery.goes_on_at)))
        .filter_map(|(database, at)| Some((database.to_owned(), at?.to_owned())))
        .collect();
    expected.sort();
    assert_eq!(told, expected);
}

const REANALYZED: &str = "judged again by other rules";
const REVISED: &str = "an incident and a finding that go on";

/// Read the same first window after both deliveries. A later interpretation and a later
/// revision become visible only as the reader's clock passes their publication.
pub fn assert_heads_at(step: usize, rows: &[(String, u64, bool)]) {
    let later = step == 1;
    for (database, revision, current) in [(REANALYZED, 1, later), (REVISED, if later { 2 } else { 1 }, true)] {
        let found =
            rows.iter().filter(|(alias, ..)| alias == database).map(|(_, revision, current)| (*revision, *current));
        assert_eq!(found.collect::<Vec<_>>(), [(revision, current)], "{database}, step {step}");
    }
}

/// The database whose incident arrived so soon that its alarm needs no times.
const JUST_NOW: &str = "a moment just now";
/// The database with an incident whose second record arrives before its first one.
const HELD_BACK: &str = "an incident without its first record";

/// The incident that can't be told after the first step, as its database and its `EpisodeId`. An alarm names both.
pub fn held_back() -> (&'static str, String) {
    (HELD_BACK, key(&["case", HELD_BACK, FOUND.case]))
}

/// What a store copies from one published analysis, and what it writes instead.
pub struct Row {
    pub range_id: String,
    pub analysis_id: String,
    /// The number of the case in its analysis, from 1. The first one brings the publication along.
    pub place: usize,
    /// How many cases the analysis has.
    pub cases: usize,
    pub resource_id: String,
    pub alias: &'static str,
    pub judged_source_id: String,
    pub read_ended: u32,
    /// When the analysis was made.
    pub recorded: u32,
    /// The checks that could find something.
    pub conclusive_checks: &'static [&'static str],
    pub case_id: String,
    /// The check of the finding.
    pub check: &'static str,
    pub revision: u32,
    pub lifecycle: &'static str,
    /// The `EpisodeId` of the incident in which this one goes on.
    pub goes_on_in: String,
    /// Since when and until when the incident went on, in minutes before the cases begin.
    pub seen: [u32; 2],
    pub rules: Rules,
    pub score: u32,
    pub severity: &'static str,
    pub is_whole: bool,
    pub has_incident: bool,
    pub has_finding: bool,
}

pub fn key(parts: &[&str]) -> String {
    digest(parts.join("/").as_bytes()).to_string()
}

/// All rows that arrive in a step.
pub fn arriving(step: usize) -> Vec<Row> {
    let mut rows = Vec::new();
    for case in cases() {
        for (number, delivery) in case.steps[step].iter().enumerate() {
            let rules = match delivery.rules {
                Rules::Current => "current",
                Rules::Others => "others",
                Rules::ForeignArchive => "foreign",
            };
            let of_the_analysis =
                |other: &&Delivery| (other.read_ended, other.rules) == (delivery.read_ended, delivery.rules);
            let place = case.steps[step][..number].iter().filter(of_the_analysis).count() + 1;
            let analysis_id = key(&["analysis", case.database, &delivery.read_ended.to_string(), rules]);
            let of_one_score = |score| Row {
                range_id: analysis_id.clone(),
                analysis_id: analysis_id.clone(),
                place,
                cases: case.steps[step].iter().filter(of_the_analysis).count()
                    + usize::from(delivery.copies == Copies::WithRowsMissing),
                resource_id: key(&["database", case.database]),
                alias: case.database,
                judged_source_id: key(&["scope", case.database]),
                read_ended: delivery.read_ended,
                recorded: delivery.read_ended,
                conclusive_checks: &[],
                case_id: key(&["case", case.database, delivery.case]),
                check: delivery.case,
                revision: delivery.revision,
                lifecycle: match delivery.state {
                    State::GoesOn => "active",
                    State::Over => "resolved",
                    State::Happened(..) => "happened",
                },
                goes_on_in: delivery.goes_on_at.map(|at| key(&["case", at, FOUND.case])).unwrap_or_default(),
                seen: match delivery.state {
                    State::GoesOn | State::Over => [BEGAN, delivery.read_ended],
                    State::Happened(first, last) => [first, last],
                },
                rules: delivery.rules,
                score,
                severity: delivery.severity,
                is_whole: delivery.is_whole,
                has_incident: matches!(delivery.shows, Shows::Both | Shows::Incident),
                has_finding: matches!(delivery.shows, Shows::Both | Shows::Finding),
            };
            rows.push(of_one_score(delivery.score));
            if delivery.copies == Copies::Contradicting {
                rows.push(of_one_score(delivery.score + 1));
            }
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
/// how many the last one counts. It asks once for both steps, and by then some go on in the incident of their server.
pub fn alarms(others: usize) -> (usize, usize) {
    let goes_on = |case: &Case| case.steps.iter().flatten().any(|delivery| delivery.goes_on_at.is_some());
    let told = cases().into_iter().filter(|case| !goes_on(case)).flat_map(|case| case.told);
    let new = told.map(|told| told.incidents.len()).sum::<usize>() + others;
    (MOST_NEW_CASES, new - MOST_NEW_CASES)
}

/// The incident that was already over when it arrived, as its database, and since when and until when it went on, in
/// minutes before the cases begin.
pub const OVER: (&str, u32, u32) = ("began and ended during an outage", BEGAN, 60);
/// Every incident of the cases began at the same time, unless it was over in a moment.
const BEGAN: u32 = 200;

/// Whether each alarm of one incident names both times, by its database. It does only if a reader could take one for the
/// other.
pub fn assert_both_times(alarms: &[(String, bool)]) {
    let of_the_cases = databases();
    for (database, both) in alarms.iter().filter(|(database, _)| of_the_cases.contains(&database.as_str())) {
        assert_eq!(*both, database != JUST_NOW, "{database}");
    }
    assert!(alarms.iter().any(|(database, _)| database == JUST_NOW), "it is one of the worst: {alarms:?}");
}

/// How a deadlock arrives in a step.
#[derive(Clone, Copy, PartialEq)]
enum Copied {
    No,
    /// The definition of a statement or of a plan is still on its way.
    WithoutTexts,
    Whole,
    /// It's there twice, with another time.
    Contradicting,
}

/// A deadlock that happened so many minutes before the cases begin, in a database that has an analysis.
struct Deadlock {
    name: &'static str,
    happened: u32,
    arrives: [Copied; STEPS],
    /// The step after which it is new.
    told: Option<usize>,
}
const DEADLOCKS: [Deadlock; 5] = [
    Deadlock { name: "just now, and read twice", happened: 2, arrives: [Copied::Whole, Copied::Whole], told: Some(0) },
    Deadlock {
        name: "its texts come later",
        happened: 3,
        arrives: [Copied::WithoutTexts, Copied::Whole],
        told: Some(0),
    },
    Deadlock { name: "held back by an outage", happened: 180, arrives: [Copied::No, Copied::Whole], told: Some(1) },
    Deadlock {
        name: "its first copies contradict each other",
        happened: 4,
        arrives: [Copied::Contradicting, Copied::Whole],
        told: Some(1),
    },
    Deadlock { name: "from before yesterday", happened: TOO_OLD, arrives: [Copied::Whole, Copied::No], told: None },
];
const WITH_DEADLOCKS: &str = "an hour that ended long ago";

/// What a store copies from one published deadlock, and what it writes instead.
pub struct DeadlockRow {
    pub range_id: String,
    pub resource_id: String,
    pub source_id: String,
    pub position: String,
    pub happened: u32,
    pub has_texts: bool,
}

/// All deadlocks that arrive in a step, each with its own read.
pub fn deadlocks_arriving(step: usize) -> Vec<DeadlockRow> {
    let arriving = DEADLOCKS.iter().filter(|deadlock| deadlock.arrives[step] != Copied::No);
    let row = |deadlock: &Deadlock, happened: u32| DeadlockRow {
        range_id: key(&["deadlocks", deadlock.name, &step.to_string()]),
        resource_id: key(&["database", WITH_DEADLOCKS]),
        source_id: key(&["events", WITH_DEADLOCKS]),
        position: key(&["position", deadlock.name]),
        happened,
        has_texts: deadlock.arrives[step] != Copied::WithoutTexts,
    };
    let copies = |deadlock: &Deadlock| {
        let other = (deadlock.arrives[step] == Copied::Contradicting).then(|| row(deadlock, deadlock.happened + 1));
        [row(deadlock, deadlock.happened)].into_iter().chain(other).collect::<Vec<_>>()
    };
    arriving.flat_map(copies).collect()
}

/// The positions of the deadlocks that are new after a step.
pub fn assert_new_deadlocks(step: usize, mut positions: Vec<String>) {
    let told = DEADLOCKS.iter().filter(|deadlock| deadlock.told == Some(step));
    positions.sort();
    let mut expected: Vec<_> = told.map(|deadlock| key(&["position", deadlock.name])).collect();
    expected.sort();
    assert_eq!(positions, expected, "step {step}");
}

#[test]
fn an_analysis_of_the_cases_keeps_its_range_when_it_arrives_again() {
    let [first, second] = [0, 1].map(|step| arriving(step).into_iter().map(|row| row.range_id).collect::<Vec<_>>());
    assert_eq!(first.iter().filter(|range| second.contains(range)).count(), 2, "only the two that are delivered twice");
}
