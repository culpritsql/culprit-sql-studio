//! Which incidents the status counts as open, and what it says about the others. Both stores calculate it from the same
//! published analyses, which only differ in their times and in what became of the incident.
use super::arrivals::{Row, Rules, key};

const DAY: u32 = 24 * 60;

/// An analysis that was collected so many minutes ago, and what it says about the only incident of its database.
#[derive(Clone, Copy)]
struct Analysis {
    ago: u32,
    revision: u32,
    lifecycle: &'static str,
    rows: Rows,
}
#[derive(Clone, Copy, PartialEq)]
enum Rows {
    There,
    /// The analysis names an incident, and its row never arrived.
    Missing,
    /// One of its two rows arrived. Nobody knows what the other one says, so neither is shown.
    HalfThere,
    /// The row arrived, and the publication didn't yet.
    OnItsWay,
    /// It's there twice, with two names of the database. Nobody knows which copy is right, so neither is shown.
    Contradicting,
}
const FOUND: Analysis = Analysis { ago: 60, revision: 1, lifecycle: "active", rows: Rows::There };

/// What the status says about the incidents of a database.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counts {
    pub active: u64,
    pub uncertain: u64,
    /// It's open, but what the archive holds about it isn't enough to show how it stands.
    pub not_shown: Option<u64>,
    pub without_first_record: Option<u64>,
    pub without_news: u64,
    /// So many minutes ago, the oldest of those without news was last seen.
    pub oldest_news: Option<u32>,
}
const NONE: Counts = Counts {
    active: 0,
    uncertain: 0,
    not_shown: Some(0),
    without_first_record: Some(0),
    without_news: 0,
    oldest_news: None,
};
const ACTIVE: Counts = Counts { active: 1, ..NONE };
const NOT_SHOWN: Counts = Counts { not_shown: Some(1), ..NONE };

struct Case {
    database: &'static str,
    analyses: Vec<Analysis>,
    counts: Counts,
    /// How the incident stands according to its newest state, if that can be shown.
    stands: Option<&'static str>,
}

fn cases() -> Vec<Case> {
    let missing = |ago| Analysis { ago, rows: Rows::Missing, ..FOUND };
    let before = Analysis { ago: 120, ..FOUND };
    let ended = Analysis { revision: 2, lifecycle: "resolved", ..FOUND };
    vec![
        Case { database: "an incident goes on", analyses: vec![FOUND], counts: ACTIVE, stands: Some("active") },
        Case { database: "an incident ended", analyses: vec![before, ended], counts: NONE, stands: Some("resolved") },
        Case {
            database: "nobody knows whether it goes on",
            analyses: vec![Analysis { lifecycle: "uncertain", ..FOUND }],
            counts: Counts { uncertain: 1, ..NONE },
            stands: Some("uncertain"),
        },
        Case {
            database: "its first record is missing",
            analyses: vec![Analysis { revision: 2, ..FOUND }],
            counts: Counts { without_first_record: Some(1), ..ACTIVE },
            stands: Some("active"),
        },
        Case {
            // The newest state is still there to read. It only doesn't count any more.
            database: "no news for more than a week",
            analyses: vec![Analysis { ago: 8 * DAY, ..FOUND }],
            counts: Counts { without_news: 1, oldest_news: Some(8 * DAY), ..NONE },
            stands: Some("active"),
        },
        Case {
            database: "no news for almost a week",
            analyses: vec![Analysis { ago: 7 * DAY - 60, ..FOUND }],
            counts: ACTIVE,
            stands: Some("active"),
        },
        Case {
            database: "news again after more than a week",
            analyses: vec![Analysis { ago: 8 * DAY, ..FOUND }, Analysis { revision: 2, ..FOUND }],
            counts: ACTIVE,
            stands: Some("active"),
        },
        Case {
            database: "a row was missing before the last news",
            analyses: vec![missing(120), FOUND],
            counts: ACTIVE,
            stands: Some("active"),
        },
        Case {
            // The missing row could say that the incident ended.
            database: "a row is missing after the last news",
            analyses: vec![before, missing(60)],
            counts: NOT_SHOWN,
            stands: None,
        },
        Case {
            database: "a row was missing, and then it goes on as before",
            // Both stores use the poll time as the original clock. Later news is a new revision.
            analyses: vec![Analysis { ago: 180, ..FOUND }, missing(120), Analysis { revision: 2, ..FOUND }],
            counts: ACTIVE,
            stands: Some("active"),
        },
        Case {
            database: "it ended, and another row of that analysis is missing",
            analyses: vec![before, Analysis { rows: Rows::HalfThere, ..ended }],
            counts: NOT_SHOWN,
            stands: None,
        },
        Case {
            database: "it ended, and the publication is on its way",
            analyses: vec![before, Analysis { rows: Rows::OnItsWay, ..ended }],
            counts: ACTIVE,
            stands: Some("active"),
        },
        Case {
            database: "it ended, and the copies contradict each other",
            analyses: vec![before, Analysis { rows: Rows::Contradicting, ..ended }],
            counts: ACTIVE,
            stands: Some("active"),
        },
        Case {
            // Nothing is known of the incident before its publication, so it isn't one that can't be shown.
            database: "it began, and the publication is on its way",
            analyses: vec![missing(120), Analysis { rows: Rows::OnItsWay, ..FOUND }],
            counts: NONE,
            stands: None,
        },
    ]
}

impl Case {
    fn rows(&self, analysis: &Analysis) -> Vec<Row> {
        let id = key(&["open", self.database, &analysis.ago.to_string()]);
        let named = |alias| Row {
            range_id: id.clone(),
            analysis_id: id.clone(),
            // The publication comes with the first row.
            place: if analysis.rows == Rows::OnItsWay { 2 } else { 1 },
            cases: if analysis.rows == Rows::HalfThere { 2 } else { 1 },
            resource_id: key(&["database", self.database]),
            alias,
            judged_source_id: key(&["scope", self.database]),
            read_ended: analysis.ago,
            recorded: analysis.ago,
            conclusive_checks: &[],
            case_id: self.episode(),
            check: "a",
            revision: analysis.revision,
            lifecycle: analysis.lifecycle,
            goes_on_in: String::new(),
            seen: [9 * DAY, analysis.ago],
            rules: Rules::Current,
            score: 50,
            severity: "high",
            is_whole: true,
            has_incident: analysis.rows != Rows::Missing,
            has_finding: false,
        };
        let other = (analysis.rows == Rows::Contradicting).then(|| named("another name of the database"));
        [named(self.database)].into_iter().chain(other).collect()
    }
    fn episode(&self) -> String {
        key(&["episode", self.database])
    }
}

/// Everything that is published before anybody asks.
pub fn published() -> Vec<Row> {
    cases().iter().flat_map(|case| case.analyses.iter().flat_map(|analysis| case.rows(analysis))).collect()
}

/// Only the status reports why an incident was left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentView {
    StatusRows,
    FleetSummary,
}

impl IncidentView {
    pub fn assert_counted(self, counted: &[(String, Counts)]) {
        for case in cases() {
            let counts = counted.iter().filter(|(alias, _)| alias == case.database).map(|(_, counts)| *counts);
            let expected = match self {
                Self::StatusRows => case.counts,
                Self::FleetSummary => Counts { not_shown: None, without_first_record: None, ..case.counts },
            };
            assert_eq!(counts.collect::<Vec<_>>(), [expected], "{self:?}: {}", case.database);
        }
    }
}

/// How the newest state of each incident is shown, by its episode.
pub fn assert_stand(heads: &[(String, String)]) {
    for case in cases() {
        let heads = heads.iter().filter(|(episode, _)| *episode == case.episode()).map(|(_, lifecycle)| &**lifecycle);
        assert_eq!(heads.collect::<Vec<_>>(), Vec::from_iter(case.stands), "{}", case.database);
    }
}
