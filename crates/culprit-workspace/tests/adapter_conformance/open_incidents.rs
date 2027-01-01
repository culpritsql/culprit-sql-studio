//! Which incidents the status counts as open, and what it says about the others. Both stores calculate it from the same
//! published analyses, which only differ in their times and in what became of the incident.
use super::arrivals::{Row, Rules, key};
use culprit_evidence::{
    analytical::{
        evidence::{
            IncidentCandidateCursor, IncidentCandidatePosition, IncidentCandidateSelection, IncidentDiscoveryRequest,
        },
        ranked_answers::OPEN_WITHOUT_NEWS_DAYS,
        read_store::AnalyticalReadStore,
    },
    delivery::contract::Contract,
};
use culprit_protocol::{CollectionTarget, IncidentDatabaseSelector, TelemetryStream};
use std::collections::BTreeSet;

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

/// The key of this server is this digit, 64 times.
pub const SERVER: &str = "5";

/// The incident of a whole server. Its test adds it beside those of the database.
pub fn at_the_server() -> String {
    key(&["episode", "a server is in trouble"])
}

/// What the list of all databases asks for: the newest row that arrived of each incident, if the incident is open in it
/// and has news. Whether such a row was published and is whole shows when the list reads it.
pub async fn assert_asked_for(store: &impl AnalyticalReadStore, contract: &Contract, database: &CollectionTarget) {
    let listed = IncidentDatabaseSelector::of(database).unwrap().unwrap();
    let another = IncidentDatabaseSelector::from_key(&key(&["another database"])).unwrap();
    let of_the_database = cases().into_iter().filter_map(|case| {
        let arrived = case.analyses.iter().filter(|analysis| analysis.rows != Rows::Missing);
        let newest = arrived.max_by_key(|analysis| (analysis.revision, std::cmp::Reverse(analysis.ago)))?;
        let is_open = matches!(newest.lifecycle, "active" | "uncertain") && newest.ago <= OPEN_WITHOUT_NEWS_DAYS * DAY;
        is_open.then(|| (case.episode(), newest.revision.to_string()))
    });
    let of_the_server = (at_the_server(), "1".to_owned());
    let of_both: BTreeSet<_> = of_the_database.chain([of_the_server.clone()]).collect();
    assert!(of_both.len() > 5, "{of_both:?}");
    let known: BTreeSet<_> = cases().iter().map(Case::episode).chain([at_the_server()]).collect();
    let of_the_database = of_both.iter().filter(|incident| **incident != of_the_server).cloned().collect();
    let server = IncidentDatabaseSelector::from_key(&SERVER.repeat(64)).unwrap();
    let questions = [
        (vec![listed.clone()], true, of_both),
        (vec![listed], false, of_the_database),
        (vec![another.clone()], true, [of_the_server.clone()].into()),
        (vec![another, server], false, [of_the_server].into()),
    ];
    for (targets, any_server, expected) in questions {
        let mut found = asked(store, contract, targets, any_server).await;
        // The archive has incidents of other tests too.
        found.retain(|(episode, _)| known.contains(episode));
        assert_eq!(found.len(), expected.len(), "each one once: {found:#?}");
        assert_eq!(found.into_iter().collect::<BTreeSet<_>>(), expected);
    }
}

async fn asked(
    store: &impl AnalyticalReadStore,
    contract: &Contract,
    targets: Vec<IncidentDatabaseSelector>,
    any_server: bool,
) -> Vec<(String, String)> {
    const PAGE: u32 = 3;
    let now = chrono::Utc::now();
    let from = now - chrono::Duration::days(OPEN_WITHOUT_NEWS_DAYS.into());
    let mut request = IncidentDiscoveryRequest {
        selection: IncidentCandidateSelection::Open { targets, any_server, from: from.to_rfc3339() },
        recorded_before: (now + chrono::Duration::hours(1)).to_rfc3339(),
        after: None,
        page_rows: PAGE,
    };
    let mut found = vec![];
    loop {
        let page = store.incident_candidates(contract, &request, 1024 * 1024).await.unwrap();
        let values = |row: &Vec<_>| store.logical_values(TelemetryStream::DerivedIncidents, row).unwrap();
        let rows: Vec<_> = page.rows.iter().map(values).collect();
        let text = |row: &serde_json::Map<_, serde_json::Value>, column: &str| {
            let value = &row[column];
            value.as_str().map_or_else(|| value.to_string(), str::to_owned)
        };
        let shown = &rows[..rows.len().min(PAGE as usize)];
        found.extend(shown.iter().map(|row| (text(row, "EpisodeId"), text(row, "Revision"))));
        let Some(last) = shown.last().filter(|_| rows.len() > shown.len()) else { return found };
        request.after = Some(IncidentCandidateCursor {
            request_sha256: request.key().unwrap(),
            position: IncidentCandidatePosition {
                episode_id: text(last, "EpisodeId"),
                controller_version: text(last, "ControllerVersion").parse().unwrap(),
                revision: text(last, "Revision").parse().unwrap(),
                range_id: text(last, "RangeId"),
                batch_id: text(last, "BatchId"),
                row_ordinal: text(last, "RowOrdinal").parse().unwrap(),
            },
        });
    }
}
