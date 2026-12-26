//! What is late, what the status says about it and what raises the alarm. Both stores calculate it from the same published
//! reads, which only differ in their times, so the cases are rows and not whole captures.
use culprit_model::plan::digest;
use culprit_protocol::derived_diagnosis::{DERIVED_DIAGNOSIS_SOURCE, DerivedDiagnosisDescription};
use std::collections::{BTreeMap, BTreeSet};

const MINUTE: u32 = 60;
const HOUR: u32 = 60 * MINUTE;
const DAY: u32 = 24 * HOUR;

/// One regular source of a database: `reads` of them, `every` so many seconds, and the newest one `ago`.
#[derive(Clone, Copy)]
struct Source {
    name: &'static str,
    server: u8,
    every: u32,
    reads: u32,
    ago: u32,
    state: &'static str,
    judged: Judged,
}
#[derive(Clone, Copy, PartialEq)]
enum Judged {
    Whole,
    CutShort,
    Never,
}
const LOCKS: Source = Source {
    name: "locks",
    server: 0,
    every: 10 * MINUTE,
    reads: 12,
    ago: 5 * MINUTE,
    state: "observed-acquisition",
    judged: Judged::Whole,
};
const CATALOG: Source = Source { name: "catalog", every: 6 * HOUR, reads: 12, ago: 5 * HOUR, ..LOCKS };

struct Case {
    database: &'static str,
    sources: Vec<Source>,
    /// The state of the status with the names of the late and of the unjudged sources.
    status: Option<(&'static str, &'static [&'static str], &'static [&'static str])>,
    /// What raises the alarm: the kind and the source.
    alarms: &'static [(&'static str, &'static str)],
}

/// Names of sources for a database that is read in many ways.
const MANY: [&str; 30] = [
    "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "b0", "b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8",
    "b9", "c0", "c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8", "c9",
];

fn cases() -> Vec<Case> {
    let quiet = |database, sources, status| Case { database, sources, status: Some(status), alarms: &[] };
    let rhythms = [(MINUTE, 60), (5 * MINUTE, 20), (15 * MINUTE, 12), (HOUR, 12), (6 * HOUR, 12), (DAY, 6)];
    let many = MANY.iter().zip(rhythms.into_iter().cycle());
    let many = many.map(|(name, (every, reads))| Source { name, every, reads, ago: every * 9 / 10, ..LOCKS });
    vec![
        quiet("many healthy sources", many.collect(), ("observed", &[], &[])),
        Case {
            database: "one source stopped",
            sources: vec![LOCKS, CATALOG, Source { name: "waits", ago: 2 * HOUR, state: "stale", ..LOCKS }],
            status: Some(("partial", &["waits"], &[])),
            alarms: &[("collection", "waits")],
        },
        quiet(
            "read once",
            vec![LOCKS, Source { name: "settings", reads: 1, ago: 20 * HOUR, ..LOCKS }],
            ("observed", &[], &[]),
        ),
        Case {
            database: "read once, and never again",
            sources: vec![LOCKS, Source { name: "settings", reads: 1, ago: 40 * HOUR, state: "stale", ..LOCKS }],
            status: Some(("partial", &["settings"], &[])),
            alarms: &[("collection", "settings")],
        },
        quiet(
            "started ten times in an hour",
            vec![LOCKS, Source { name: "catalog", every: 2 * MINUTE, reads: 10, ago: 5 * HOUR, ..LOCKS }],
            ("observed", &[], &[]),
        ),
        quiet(
            "moved to another server",
            vec![LOCKS, Source { server: 1, ago: 3 * HOUR, state: "read-elsewhere", ..LOCKS }],
            ("observed", &[], &[]),
        ),
        quiet(
            "a source that nobody reads any more",
            vec![LOCKS, Source { name: "waits", ago: 8 * DAY, state: "no-longer-read", ..LOCKS }],
            ("observed", &[], &[]),
        ),
        quiet(
            "removed from Culprit",
            vec![Source { ago: 8 * DAY, state: "no-longer-read", ..LOCKS }],
            ("no-longer-read", &[], &[]),
        ),
        Case {
            database: "the collector stopped",
            sources: vec![Source { ago: 3 * HOUR, state: "stale", ..LOCKS }],
            status: Some(("stale", &["locks"], &[])),
            alarms: &[("collection", "locks"), ("diagnosis", DERIVED_DIAGNOSIS_SOURCE)],
        },
        quiet(
            "one source without an analysis",
            vec![LOCKS, Source { judged: Judged::Never, ..CATALOG }],
            ("partial", &[], &["catalog"]),
        ),
        quiet(
            "a read that was cut short",
            vec![Source { ago: 2 * MINUTE, ..LOCKS }, Source { judged: Judged::CutShort, ..CATALOG }],
            ("partial", &[], &["catalog"]),
        ),
        Case {
            database: "never analyzed",
            sources: vec![Source { judged: Judged::Never, ..LOCKS }],
            status: None,
            alarms: &[("diagnosis-unavailable", "")],
        },
        Case {
            database: "read for the first time",
            sources: vec![Source { every: MINUTE, reads: 2, ago: 10, judged: Judged::Never, ..LOCKS }],
            status: None,
            alarms: &[],
        },
    ]
}

/// One row of the publications. The rest of it comes from the published analysis that a store copies.
pub struct PublishedRead {
    pub range_id: String,
    pub resource_id: String,
    pub source_id: String,
    pub logical_source_id: String,
    pub source_name: &'static str,
    pub seconds_ago: u32,
    /// The source whose read the row judges, if it is an analysis, and whether that read was complete.
    pub judges: Option<(String, bool)>,
}

fn key(parts: &[&str]) -> String {
    digest(parts.join("/").as_bytes()).to_string()
}
fn read(database: &str, name: &'static str, server: u8, seconds_ago: u32) -> PublishedRead {
    let server = server.to_string();
    PublishedRead {
        range_id: key(&["range", database, name, &server, &seconds_ago.to_string()]),
        resource_id: key(&["database", database]),
        source_id: key(&["scope", database, name, &server]),
        logical_source_id: key(&["source", database, name, &server]),
        source_name: name,
        seconds_ago,
        judges: None,
    }
}

pub fn published() -> Vec<PublishedRead> {
    let mut rows = Vec::new();
    for case in cases() {
        for source in &case.sources {
            for number in 0..source.reads {
                rows.push(read(case.database, source.name, source.server, source.ago + number * source.every));
            }
            if source.judged == Judged::Never {
                continue;
            }
            // Each analysis has a key of its own, like every one that a collector writes. All of a database are one source.
            let own = read(case.database, source.name, source.server, source.ago);
            let mut analysis = read(case.database, DERIVED_DIAGNOSIS_SOURCE, 0, source.ago);
            analysis.range_id = key(&["analysis", &own.range_id]);
            analysis.source_id = key(&["scope", &analysis.range_id]);
            analysis.judges = Some((own.source_id, source.judged == Judged::Whole));
            rows.push(analysis);
        }
    }
    rows
}

/// What a store says of one source: the resource, the logical source and the state.
pub fn assert_states(answers: &[[String; 3]]) {
    let said = |source: &PublishedRead| {
        let found = answers
            .iter()
            .filter(|[resource, logical, _]| (resource, logical) == (&source.resource_id, &source.logical_source_id));
        found.map(|[.., state]| state.as_str()).collect::<Vec<_>>()
    };
    for case in cases() {
        for source in &case.sources {
            let own = read(case.database, source.name, source.server, source.ago);
            assert_eq!(said(&own), [source.state], "{}: {} of server {}", case.database, source.name, source.server);
        }
    }
}

/// What a store says of one database: the resource, the state, and the late and the unjudged sources.
pub fn assert_statuses(answers: &[(String, String, Vec<String>, Vec<String>)]) {
    for case in cases() {
        let resource = key(&["database", case.database]);
        let said = answers.iter().filter(|(id, ..)| *id == resource);
        let said = said.map(|(_, state, late, unjudged)| (state.as_str(), late.clone(), unjudged.clone()));
        let names = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
        let expected = case.status.map(|(state, late, unjudged)| (state, names(late), names(unjudged)));
        assert_eq!(said.collect::<Vec<_>>(), expected.into_iter().collect::<Vec<_>>(), "{}", case.database);
    }
}

/// The rows of the alarm that aren't zero: the resource, the logical source and the kind. Nothing else may raise it.
pub fn assert_alarms(raised: &[[String; 3]]) {
    let mut names = BTreeMap::new();
    let mut expected = BTreeSet::new();
    for case in cases() {
        names.insert(key(&["database", case.database]), case.database);
        for (kind, source) in case.alarms {
            let logical = if source.is_empty() { String::new() } else { key(&["source", case.database, source, "0"]) };
            expected.insert((case.database, logical, kind.to_string()));
        }
    }
    let raised = raised.iter().map(|[resource, logical, kind]| {
        (names.get(resource).copied().unwrap_or("another database"), logical.clone(), kind.clone())
    });
    assert_eq!(raised.collect::<BTreeSet<_>>(), expected);
}

/// The parts of the copied analysis that a row replaces: when it was observed, the read it judges, its counts and its
/// completeness. The copies have no rows of their own.
pub struct Replaced {
    pub observed_until: String,
    pub judged: String,
    pub counts: String,
}
impl Replaced {
    pub fn of(description: &DerivedDiagnosisDescription) -> Self {
        let counts = &description.counts;
        Self {
            observed_until: format!("\"observed_until\":\"{}\"", description.observed_until),
            judged: description.inputs[0].capture.source_scope_id.clone(),
            counts: format!(
                "\"counts\":{{\"changes\":{},\"findings\":{},\"incidents\":{}}}",
                counts.changes, counts.findings, counts.incidents
            ),
        }
    }
}
pub const NO_COUNTS: &str = "\"counts\":{\"changes\":0,\"findings\":0,\"incidents\":0}";
pub const COMPLETE: &str = "\"input_read_complete\":true";
pub const CUT_SHORT: &str = "\"input_read_complete\":false";

#[test]
fn each_read_of_the_cases_is_a_range_of_its_own() {
    let rows = published();
    let ids = rows.iter().map(|row| &row.range_id).collect::<BTreeSet<_>>();
    assert_eq!(ids.len(), rows.len());
}
