//! Missing evidence never raises a severity, makes a finding surer, clears a problem or creates a finding.
//!
//! Every demo scan, and a small scan for each problem no demo has, is analyzed again without one thing it measured:
//! first each number, time and yes-or-no, blanked in every row that has it, then each source, read in part, not at all
//! and without a word about it. No list says what a check reads. A check that reads more than it declares gives itself
//! away: it loses its finding and still says that it looked.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use culprit_check_kit::test_support::{Places, claims_more, is_blanked, is_measured, places};
use culprit_checks::cause::recorded_work;
use culprit_clickhouse_knowledge::evidence::OBSERVATION_SOURCES;
use culprit_model::{
    check_evidence::{CheckAssessment, CheckStatus},
    refinement::{RefinementDecision, RefinementOutcome},
    reports::verification::VerifyStatus,
};
use serde_json::{Value, json};

use crate::{Finding, Report, SnapshotDraft};

mod fixtures;
mod given;
mod reach;

/// Few, so the other tests of a run aren't slowed down.
const THREADS: usize = 4;

/// A check that keeps quiet about what another finding already explains. It decides that before refinement, so no merge
/// is recorded. Its own finding may appear when the other one goes.
const LEAVES_IT_TO: [(&str, &str, &str); 2] = [
    (
        "scan-heavy",
        "filtered-scan",
        "the server counted the full reads, and a plan names their filter and the index to add",
    ),
    ("lock-time", "failing-query", "the runs that waited are the ones that timed out"),
];

/// What says that a failed insert, the flush that wrote it and its table's failures are one problem. `clickhouse-health`
/// reports them apart without it.
const JOINS_FAILED_INSERTS: [&str; 3] = [
    ".observations[].body.data.fact.data.observation.flushed_us",
    "system.asynchronous_insert_log",
    "system.query_log.exceptions",
];

/// Values of one engine whose absence doesn't mean "not measured".
const NOT_A_MEASUREMENT: [(&str, &str, &str); 3] = [
    (
        "mssql",
        ".indexes[].native.facts.contention",
        "an index unused since the server loaded it has no counters, and their source says if they were read",
    ),
    ("mssql", ".indexes[].native", "it holds those counters"),
    (
        "mysql",
        ".tables[].storage",
        "a table without triggers and partitions has none, and their sources say if they were read",
    ),
];

/// A measurement kept in two places is lost in both.
const KEPT_TWICE: [(&str, &str); 1] = [(".tables[].rows", ".workload.queries[].plan.root.table_rows")];

/// Where a scan keeps what a source reads, besides its observations. `None` for a source nobody placed.
fn rows_of(source: &str) -> Option<&'static [&'static str]> {
    Some(match source {
        "workload" | "query_store" | "query log" => &[".workload"],
        "system.query_log.timeline" => &[".workload.timeline"],
        "query costs" | "query errors" | "system.query_log.exceptions" => &[".workload.queries[].costs"],
        "query_waits" => &[".workload.queries[].waits"],
        "catalog" => &[".tables", ".indexes", ".columns", ".foreign_keys"],
        "tables" => &[".tables"],
        "query_families" => &[".query_families"],
        "tuning" => &[".native.facts.tuning.recommendations"],
        "suspect_pages" => &[".native.facts.suspect_pages"],
        "plan cache use" => &[".native.facts.plan_cache"],
        "table storage" | "partitions" => &[".tables[].storage"],
        "sizes" => &[".tables[].total_bytes", ".tables[].data_bytes", ".tables[].index_bytes", ".indexes[].size_bytes"],
        "indexes" => &[".indexes"],
        "index contention" => &[".indexes[].native.facts.contention"],
        "columns" => &[".columns"],
        "foreign_keys" => &[".foreign_keys"],
        "constraints" => &[".constraints"],
        "statistics" => &[".statistics"],
        "missing_indexes" => &[".missing_indexes"],
        "histograms" => &[".histograms"],
        "settings" | "advice settings" => &[".settings"],
        "waits" => &[".waits"],
        "resources" => &[".resources", ".pressure.signals"],
        "file latency" => &[".pressure.files"],
        "replication" => &[".pressure.replicas"],
        "open transactions" => &[".pressure.oldest_transaction"],
        "database statistics" | "checkpoints" | "connection-use" | "global status" => &[".pressure.signals"],
        // Observations only, a part of other rows, or nothing in the demos: then only the outcome of the read is lost.
        "archiver"
        | "checksum_failures"
        | "cluster_health"
        | "file_capacity"
        | "foreign-key-check"
        | "log_capacity"
        | "memory grants per query"
        | "multixacts"
        | "posture"
        | "query compilation"
        | "sequence_capacity"
        | "server-set-up"
        | "standby_conflicts"
        | "statement-runtime-cache"
        | "subscription_errors"
        | "cleanup prepared"
        | "cleanup slots"
        | "sessions"
        | "temp_capacity"
        | "wal_file" => &[],
        _ if source.starts_with("docdb-") || source.starts_with("timescale-") => &[],
        _ if OBSERVATION_SOURCES.iter().any(|(_, name)| *name == source) => &[],
        _ if fixtures::is_checked_read(source) => &[],
        _ => return None,
    })
}

/// An observation names its source, except a count of failures and a ClickHouse row, which only say what they are.
fn is_read_by(observation: &Value, source: &str) -> bool {
    let data = &observation["body"]["data"];
    observation["source"] == source
        || (source == "archiver" && data["kind"] == "archive-failures")
        || (source == "checksum_failures" && data["kind"] == "checksum-failures")
        || OBSERVATION_SOURCES.iter().any(|(kind, name)| *name == source && json!(kind) == data["fact"]["data"]["kind"])
}

/// An error when the scan can't be read: the type of the missing value has no way to say "unknown".
fn analyze(scan: Value) -> serde_json::Result<Report> {
    let snapshot: SnapshotDraft = serde_json::from_value(scan)?;
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    Ok(crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap())
}

enum Loss {
    Value(String),
    /// Half of the rows are missing: the even ones or the odd ones.
    Part(String, usize),
    Source(String),
    /// Nobody read it, and the scan doesn't say so.
    Unrecorded(String),
}

impl Loss {
    fn name(&self) -> &str {
        match self {
            Self::Value(name) | Self::Part(name, _) | Self::Source(name) | Self::Unrecorded(name) => name,
        }
    }
}

impl std::fmt::Display for Loss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Value(path) => write!(f, "without {path}"),
            Self::Part(source, _) => write!(f, "with half of what \"{source}\" reads"),
            Self::Source(source) => write!(f, "without what \"{source}\" reads"),
            Self::Unrecorded(source) => write!(f, "without a word about \"{source}\""),
        }
    }
}

struct Demo {
    name: String,
    scan: Value,
    places: Places,
    report: Report,
}

impl Demo {
    /// Every demo scan in `fixtures/`, alone or in its report, and the small ones.
    fn all() -> Vec<Self> {
        let files = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures")).unwrap();
        let mut paths: Vec<_> = files.map(|file| file.unwrap().path()).collect();
        paths.sort();
        let demos =
            paths.iter().filter_map(|path| Self::open(path.file_name()?.to_str()?.strip_suffix(".json")?, path));
        let small = fixtures::all().into_iter().map(|(name, scan)| Self::of(name, serde_json::to_value(scan).unwrap()));
        demos.chain(small).collect()
    }

    fn open(name: &str, path: &Path) -> Option<Self> {
        if !name.contains("-demo") {
            return None;
        }
        let mut scan: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        if let Some(snapshot) = scan.get_mut("snapshot") {
            scan = snapshot.take();
        }
        Some(Self::of(name, scan))
    }

    fn of(name: &str, scan: Value) -> Self {
        Self { name: name.to_owned(), report: analyze(scan.clone()).unwrap(), places: places(&scan), scan }
    }

    fn losses(&self) -> Vec<Loss> {
        let measured =
            |(path, places): &(&String, &Vec<String>)| is_measured(path, self.scan.pointer(&places[0]).unwrap());
        let values = self.places.iter().filter(measured).map(|(path, _)| Loss::Value(path.clone()));
        let sources = self.sources().flat_map(|source| {
            [
                Loss::Part(source.into(), 0),
                Loss::Part(source.into(), 1),
                Loss::Source(source.into()),
                Loss::Unrecorded(source.into()),
            ]
        });
        values.chain(sources).collect()
    }

    fn sources(&self) -> impl Iterator<Item = &str> {
        self.scan["sources"].as_array().unwrap().iter().map(|source| source["source"].as_str().unwrap())
    }

    fn places(&self, path: &str) -> impl Iterator<Item = &String> {
        self.places.get(path).into_iter().flatten()
    }

    fn without(&self, loss: &Loss) -> Value {
        let mut scan = self.scan.clone();
        match loss {
            Loss::Value(path) => {
                let copy = KEPT_TWICE.iter().find(|(kept, _)| kept == path).map_or("", |(_, copy)| *copy);
                for place in self.places(path).chain(self.places(copy).filter(|_| !copy.is_empty())) {
                    // What lies inside something that was already blanked is gone with it.
                    if let Some(value) = scan.pointer_mut(place) {
                        *value = Value::Null;
                    }
                }
            }
            Loss::Part(source, half) => {
                let mut row = 0;
                self.drop_rows(&mut scan, source, "partial", &mut |_| {
                    row += 1;
                    row % 2 == *half
                });
            }
            Loss::Source(source) => self.drop_rows(&mut scan, source, "unavailable", &mut |_| false),
            Loss::Unrecorded(source) => {
                self.drop_rows(&mut scan, source, "unavailable", &mut |_| false);
                scan["sources"].as_array_mut().unwrap().retain(|outcome| outcome["source"] != source.as_str());
            }
        }
        scan
    }

    fn drop_rows(&self, scan: &mut Value, source: &str, state: &str, keep: &mut dyn FnMut(&Value) -> bool) {
        for outcome in scan["sources"].as_array_mut().unwrap() {
            if outcome["source"] == source {
                outcome["state"] = state.into();
                outcome["reason"] = json!({ "text": "permission denied" });
            }
        }
        let paths = rows_of(source).unwrap_or_default();
        for place in paths.iter().flat_map(|path| self.places(path)) {
            let rows = scan.pointer_mut(place).unwrap();
            match rows {
                Value::Array(rows) => rows.retain(&mut *keep),
                // A source read in part still has a workload: fewer statements of it.
                _ if state == "partial" && rows.get("queries").is_some() => {
                    rows["queries"].as_array_mut().unwrap().retain(&mut *keep)
                }
                _ if keep(rows) => {}
                _ => *rows = Value::Null,
            }
        }
        if let Some(Value::Array(observations)) = scan.get_mut("observations") {
            observations.retain(|row| !is_read_by(row, source) || keep(row));
        }
    }
}

/// The findings that `finding` was merged into, followed to the ones that are shown.
fn merged_into<'a>(report: &'a Report, finding: &str, queries: &[&str]) -> Vec<&'a Finding> {
    // A finding about a table is named after the statement instead when the catalog can't tell which table it is.
    let kind = |id: &str| id.rsplit_once(':').map(|(kind, _)| kind.to_owned());
    let is_this = |decision: &&RefinementDecision| {
        decision.finding == finding
            || (kind(&decision.finding) == kind(finding) && !queries.is_empty() && decision.queries == queries)
    };
    let mut shown = Vec::new();
    for decision in report.refinement.iter().filter(is_this) {
        let into = match &decision.outcome {
            RefinementOutcome::Absorbed { into } => std::slice::from_ref(into),
            RefinementOutcome::Covered { by } => by.as_slice(),
            _ => continue,
        };
        for id in into {
            match report.findings.iter().find(|finding| finding.id == id.as_str()) {
                Some(finding) => shown.push(finding),
                None => shown.extend(merged_into(report, id, &[])),
            }
        }
    }
    shown
}

fn left_to<'a>(
    more: &'a Report,
    loss: &Loss,
    finding: &Finding,
    used: &mut BTreeSet<&'static str>,
) -> Vec<&'a Finding> {
    if let Some(join) = JOINS_FAILED_INSERTS.iter().find(|join| **join == loss.name())
        && finding.check == "clickhouse-health"
    {
        used.insert(join);
        return more.findings.iter().filter(|other| other.check == finding.check).collect();
    }
    let Some((check, other, _)) = LEAVES_IT_TO.iter().find(|(check, ..)| finding.check == *check) else {
        return Vec::new();
    };
    let shares = |other: &Finding| {
        other.queries.iter().any(|query| finding.queries.iter().any(|own| own.id == query.id))
            || finding.subject.name == other.subject.name
    };
    let found: Vec<_> = more.findings.iter().filter(|f| f.check == *other && shares(f)).collect();
    if !found.is_empty() {
        used.insert(check);
    }
    found
}

fn queries_of(finding: &Finding) -> Vec<&str> {
    finding.queries.iter().map(|query| query.id.as_str()).collect()
}

/// Whether the report has this finding. A statement can have several queries, and the slowest of them names its finding.
/// The readers of two reports know it by the work that was recorded for it, whichever query that is.
fn reports(report: &Report, finding: &Finding) -> bool {
    let statement = recorded_work(&finding.facts);
    let is_same = |now: &&Finding| statement.is_some() && recorded_work(&now.facts) == statement;
    report.findings.iter().any(|now| now.id == finding.id || is_same(&now))
}

/// What the report says with less evidence that it didn't say with more.
fn unfounded(more: &Report, less: &Report, loss: &Loss, used: &mut BTreeSet<&'static str>) -> Vec<String> {
    let mut problems = Vec::new();
    for finding in &less.findings {
        if let Some(before) = more.findings.iter().find(|before| before.id == finding.id) {
            problems.extend(claims_more(&before.base, &finding.base));
            continue;
        }
        // It was there before, but its list was full.
        if more.coverage().is_unlisted(finding.id.as_str()) {
            continue;
        }
        let mut causes = merged_into(more, finding.id.as_str(), &queries_of(finding));
        // Some IDs hold where the evidence was read. Without it, the same finding has another ID.
        causes.extend(more.findings.iter().filter(|before| {
            before.check == finding.check
                && before.title == finding.title
                && !less.findings.iter().any(|now| now.id == before.id)
        }));
        causes.extend(left_to(more, loss, finding, used));
        if !causes.iter().any(|cause| finding.severity <= cause.severity) {
            problems.push(format!("{} appears, {:?}", finding.id, finding.severity));
        }
    }
    for finding in &more.findings {
        let queries = queries_of(finding);
        if !reports(less, finding)
            && less.finding_absence_problem(finding.id.as_str(), finding.check.as_str(), &queries).is_none()
        {
            problems.push(format!("{} counts as fixed", finding.id));
        }
    }
    for now in less.assessments.iter().filter(|now| now.status == CheckStatus::Assessed) {
        let before = more.assessments.iter().find(|before| before.check == now.check);
        if before.is_none_or(|b| matches!(b.status, CheckStatus::Unavailable | CheckStatus::InsufficientEvidence)) {
            problems.push(format!("{} couldn't be assessed and now is", now.check));
        }
    }
    problems
}

#[test]
fn the_plan_cache_totals_complete_the_check_that_needs_them() {
    let scans = fixtures::all();
    let (_, scan) = scans.into_iter().find(|(name, _)| *name == "mssql-query-store").unwrap();
    let report = analyze(serde_json::to_value(scan).unwrap()).unwrap();
    assert!(report.findings.iter().any(|finding| finding.id == "query-family:plan-cache"));
    assert_eq!(CheckAssessment::unique(&report.assessments, "query-family").unwrap().reason, None);
}

/// Such a check looks at the server. It isn't doubtful only because its numbers belong to no database.
#[test]
fn numbers_of_the_whole_server_answer_and_say_whose_they_are() {
    let assessed = |name: &str, check: &str, without: Option<&str>| {
        let (_, scan) = fixtures::all().into_iter().find(|(own, _)| *own == name).unwrap();
        let demo = Demo::of(name, serde_json::to_value(scan).unwrap());
        let less = without.map(|path| analyze(demo.without(&Loss::Value(path.into()))).unwrap());
        let report = less.as_ref().unwrap_or(&demo.report);
        let assessment = CheckAssessment::unique(&report.assessments, check).unwrap();
        (assessment.status, assessment.reason.as_ref().map(ToString::to_string))
    };
    let whose = culprit_model::t!("evidence.whole_server", time = culprit_model::format::duration(240.0 * 3_600_000.0));
    let doubt = culprit_model::t!("evidence.whole_server_uncounted");
    let clean = [
        ("mysql-quiet", "mysql-waiting", "row-lock-waits"),
        ("mysql-quiet", "mysql-waiting", "metadata-lock-waits"),
        ("mysql-quiet", "mysql-waiting", "worker-pressure"),
        ("postgres-quiet", "postgres-busy", "checkpoint-pressure"),
    ];
    for (quiet, busy, check) in clean {
        assert_eq!(assessed(quiet, check, None), (CheckStatus::Assessed, Some(whose.clone())), "{check}");
        let uncounted = assessed(quiet, check, Some(".pressure.signals[].counted_hours"));
        assert_eq!(uncounted, (CheckStatus::InsufficientEvidence, Some(doubt.clone())), "{check}");
        assert_eq!(assessed(busy, check, None), (CheckStatus::Findings, None), "{check}");
    }
}

/// A login that can't read one value still gets a sure answer from each check that doesn't need it.
#[test]
fn a_value_with_a_source_of_its_own_is_missed_by_nobody_else() {
    use culprit_postgres_knowledge::scan_sources::{
        ADVICE_SETTINGS, BLOAT_ESTIMATE, CONNECTIONS, STATEMENT_RESET, UNENCRYPTED_SESSIONS, WAL_BUFFERS,
    };
    let mut postgres: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/postgres-demo.json")).unwrap();
    crate::analysis::postgres_settings_fixture::record_settings_acquisition(&mut postgres, true);
    postgres.sources.push(culprit_model::SourceOutcome {
        source: culprit_model::SourceId::parse(ADVICE_SETTINGS.name).unwrap(),
        state: culprit_model::SourceState::Collected,
        reason: None,
    });
    let mssql: SnapshotDraft = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
    for (scan, source, needed_by) in [
        (&postgres, CONNECTIONS, &[][..]),
        (&postgres, BLOAT_ESTIMATE, &[]),
        (&postgres, UNENCRYPTED_SESSIONS, &[]),
        (&postgres, WAL_BUFFERS, &["config"]),
        (&postgres, STATEMENT_RESET, &["config"]),
        (&mssql, culprit_mssql::sources::UNENCRYPTED_SESSIONS, &[]),
    ] {
        let mut scan = serde_json::to_value(scan).unwrap();
        let read = analyze(scan.clone()).unwrap();
        let unread = json!({ "source": source.name, "state": "unavailable" });
        scan["sources"].as_array_mut().unwrap().push(unread);
        let less = analyze(scan).unwrap();
        let unsure: Vec<_> = (read.assessments.iter().zip(&less.assessments))
            .filter(|(before, now)| json!(before) != json!(now))
            .map(|(before, _)| before.check.as_str())
            .collect();
        assert_eq!(unsure, needed_by, "without {}", source.name);
    }
}

/// One of the small scans, of a database that has a name. Only scans that say which database they read are compared.
fn of_a_known_database(name: &str) -> Value {
    let (_, scan) = fixtures::all().into_iter().find(|(small, _)| *small == name).unwrap();
    let mut scan = serde_json::to_value(scan).unwrap();
    let (engine, database) = (scan["server"]["engine"].clone(), scan["server"]["database"].clone());
    let location = json!({ "kind": "server", "host": "db.example.test", "port": 1433, "instance": null });
    scan["identity"] = json!({ "engine": engine, "database": database, "location": location, "incarnation": null });
    scan
}

/// The scan that came after this one.
fn a_later_one(mut scan: Value) -> Value {
    scan["id"] = json!("20301224T120000.000Z");
    scan["taken_at"] = json!("2030-12-24T12:00:00Z");
    scan
}

/// What the digest says about two scans: which findings are fixed, and which are new.
fn changes(before: &Report, after: &Report) -> [Vec<String>; 2] {
    let roster = culprit_portable_roster::builtin_roster();
    let resolve = |report| crate::ResolvedReport::resolve(report, &roster).unwrap();
    let digest = crate::analysis::digest_in(&resolve(after), Some(&resolve(before)), 50, 5).unwrap();
    let since = digest.since.unwrap();
    [since.fixed, since.new].map(|findings| findings.into_iter().map(|finding| finding.id).collect())
}

/// Its server has the statement as two queries, and the finding has the name of the slower one. In the second scan that is
/// the other query.
#[test]
fn a_statement_stays_one_finding_when_another_of_its_queries_becomes_the_slowest() {
    let scan = of_a_known_database("mssql-one-statement");
    let before = analyze(scan.clone()).unwrap();
    let mut scan = a_later_one(scan);
    let queries = scan["workload"]["queries"].as_array_mut().unwrap();
    let faster = queries.iter_mut().find(|query| query["id"] == "62").unwrap();
    (faster["total_time_ms"], faster["mean_time_ms"]) = (json!(60_000.0), json!(60.0));
    let after = analyze(scan).unwrap();
    let heavy = |report: &Report| -> Vec<String> {
        let found = report.findings.iter().filter(|finding| finding.check == "heavy-query");
        found.map(|finding| finding.id.to_string()).collect()
    };
    assert_eq!((heavy(&before), heavy(&after)), (vec!["heavy-query:61".into()], vec!["heavy-query:62".into()]));

    let verified = crate::compare_reports(&before, &after, &heavy(&before));
    assert_eq!(verified.findings[0].status, VerifyStatus::StillPresent);
    assert!(verified.new_findings.is_empty(), "{:?}", verified.new_findings);
    assert_eq!(changes(&before, &after), [Vec::<String>::new(), Vec::new()]);
}

/// The totals of a plan cache with too many plans aren't read. That leaves only the finding about the whole cache open.
#[test]
fn a_family_that_is_gone_is_fixed_although_the_plan_cache_was_too_large_to_add_up() {
    const FAMILY: &str = "query-family:0x0123456789ABCDEF";
    const PLAN_CACHE: &str = "query-family:plan-cache";
    let demo = Demo::of("mssql-query-store", of_a_known_database("mssql-query-store"));
    let unread = Loss::Source(culprit_mssql::read_sources::query_store::PLAN_CACHE_USE.id.into());
    let mut scan = a_later_one(demo.without(&unread));
    scan["query_families"] = json!([]);
    let after = analyze(scan).unwrap();
    let ids = [FAMILY, PLAN_CACHE].map(str::to_owned);
    for id in &ids {
        assert!(demo.report.findings.iter().any(|finding| finding.id == id.as_str()), "{id}");
    }
    let assessment = CheckAssessment::unique(&after.assessments, "query-family").unwrap();
    assert_eq!(assessment.status, CheckStatus::InsufficientEvidence);
    assert_eq!(assessment.reason_about, [PLAN_CACHE]);

    let verified = crate::compare_reports(&demo.report, &after, &ids);
    let states: Vec<_> = verified.findings.iter().map(|finding| (finding.id.as_str(), finding.status)).collect();
    assert_eq!(states, [(FAMILY, VerifyStatus::Fixed), (PLAN_CACHE, VerifyStatus::Unknown)]);

    let [mut fixed, _] = changes(&demo.report, &after);
    fixed.retain(|id| id.starts_with("query-family:"));
    assert_eq!(fixed, [FAMILY]);
}

/// No demo has slow storage or many processors. With these numbers every file that a check judges is slow, and a query
/// may use too many processors.
fn with_slow_files_and_many_processors(scan: &Value) -> Value {
    let mut scan = scan.clone();
    if let Some(pressure) = scan.pointer_mut("/pressure").and_then(Value::as_object_mut) {
        pressure.insert("cpus".into(), json!(64.0));
    }
    for file in scan.pointer_mut("/pressure/files").and_then(Value::as_array_mut).into_iter().flatten() {
        for (count, time) in [("reads", "read_ms"), ("writes", "write_ms")] {
            (file[count], file[time]) = (json!(1e4), json!(1e7));
        }
        for operation in ["read", "write"] {
            file["context"][operation] = json!("storage-operation");
        }
    }
    scan
}

#[test]
fn less_evidence_never_makes_a_report_say_more() {
    let demos = Demo::all();
    let cases: Vec<_> = demos.iter().flat_map(|demo| demo.losses().into_iter().map(move |loss| (demo, loss))).collect();
    let (next, analyzed) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let (problems, used) = (Mutex::new(BTreeMap::<String, BTreeSet<&str>>::new()), Mutex::new(BTreeSet::new()));
    let doubted = Mutex::new(BTreeSet::new());
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                while let Some((demo, loss)) = cases.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let Ok(report) = analyze(demo.without(loss)) else {
                        assert!(matches!(loss, Loss::Value(_)), "{} can't be read {loss}", demo.name);
                        continue;
                    };
                    analyzed.fetch_add(1, Ordering::Relaxed);
                    doubted.lock().unwrap().extend(report.assessments.iter().flat_map(|a| a.reason_about.clone()));
                    let mut exceptions = BTreeSet::new();
                    let found = unfounded(&demo.report, &report, loss, &mut exceptions);
                    let listed = NOT_A_MEASUREMENT.iter().find(|(engine, path, _)| {
                        demo.scan["server"]["engine"] == *engine && matches!(loss, Loss::Value(lost) if lost == path)
                    });
                    match listed {
                        Some((_, path, _)) if !found.is_empty() => {
                            used.lock().unwrap().insert(*path);
                        }
                        _ => {
                            used.lock().unwrap().extend(exceptions);
                            for problem in found {
                                problems
                                    .lock()
                                    .unwrap()
                                    .entry(format!("{problem} {loss}"))
                                    .or_default()
                                    .insert(demo.name.as_str());
                            }
                        }
                    }
                }
            });
        }
    });
    eprintln!("{} of {} losses could be analyzed", analyzed.into_inner(), cases.len());
    let problems = problems.into_inner().unwrap();
    let problems: Vec<_> = problems.iter().map(|(problem, scans)| format!("{problem} {scans:?}")).collect();
    assert!(problems.is_empty(), "{} problems:\n{}", problems.len(), problems.join("\n"));
    let listed =
        LEAVES_IT_TO.iter().map(|(check, ..)| *check).chain(NOT_A_MEASUREMENT.iter().map(|(_, path, _)| *path));
    let listed = listed.chain(JOINS_FAILED_INSERTS);
    assert_eq!(listed.collect::<BTreeSet<_>>(), used.into_inner().unwrap(), "exceptions listed, and used");

    let doubted = doubted.into_inner().unwrap();
    assert!(!doubted.is_empty());
    let worse: Vec<_> =
        demos.iter().map(|demo| analyze(with_slow_files_and_many_processors(&demo.scan)).unwrap()).collect();
    let reports = || demos.iter().map(|demo| &demo.report).chain(&worse);
    for id in doubted {
        let known = reports().any(|report| report.findings.iter().any(|finding| finding.id == id));
        assert!(known, "a reason is about {id}, which no check reports");
    }
}

/// Neither the order of the rows nor one more row says anything about the ones that were there.
#[test]
fn harmless_changes_fix_nothing() {
    let mut problems = BTreeSet::new();
    let mut analyzed = 0;
    for demo in Demo::all() {
        let lists: BTreeSet<_> = demo
            .sources()
            .flat_map(|source| rows_of(source).unwrap_or_default())
            .flat_map(|path| demo.places(if *path == ".workload" { ".workload.queries" } else { path }))
            .filter(|place| demo.scan.pointer(place).is_some_and(|rows| rows.as_array().is_some_and(|r| !r.is_empty())))
            .collect();
        for place in lists {
            for one_more in [false, true] {
                let mut scan = demo.scan.clone();
                let rows = scan.pointer_mut(place).unwrap().as_array_mut().unwrap();
                if one_more {
                    let mut row = rows[0].clone();
                    let named = ["id", "name", "file"].into_iter().find(|key| row[*key].is_string());
                    let Some(name) = named.map(|key| &mut row[key]) else { continue };
                    *name = json!(format!("{}-more", name.as_str().unwrap()));
                    rows.insert(0, row);
                } else {
                    rows.reverse();
                }
                let Ok(after) = analyze(scan) else {
                    problems.insert(format!("{}: {place} can't be read, one more: {one_more}", demo.name));
                    continue;
                };
                analyzed += 1;
                let gone = demo.report.findings.iter().filter(|finding| !reports(&after, finding));
                for finding in gone.filter(|finding| {
                    let queries = queries_of(finding);
                    after.finding_absence_problem(finding.id.as_str(), finding.check.as_str(), &queries).is_none()
                }) {
                    problems.insert(format!("{}: {} is fixed by {place}, one more: {one_more}", demo.name, finding.id));
                }
                for finding in after.findings.iter().filter(|finding| !one_more && !reports(&demo.report, finding)) {
                    problems.insert(format!("{}: {} is new by {place} in reverse", demo.name, finding.id));
                }
            }
        }
    }
    assert!(analyzed > 0);
    assert!(problems.is_empty(), "{} of {analyzed}: {problems:#?}", problems.len());
}

#[test]
fn every_source_a_demo_reads_has_its_rows_placed() {
    let demos = Demo::all();
    let sources: BTreeSet<_> = demos.iter().flat_map(Demo::sources).collect();
    let is_placed = |source: &&&str| {
        rows_of(source)
            .is_some_and(|paths| paths.iter().all(|path| demos.iter().any(|demo| demo.places.contains_key(*path))))
    };
    let unplaced: Vec<_> = sources.iter().filter(|source| !is_placed(source)).collect();
    assert!(unplaced.is_empty(), "no place in `rows_of`, or one that no demo has: {unplaced:?}");
}

#[test]
fn every_check_reports_in_some_scan() {
    let mut silent: BTreeSet<String> = super::builtins()
        .map(|check| check.declaration())
        .filter(|declaration| !is_blanked(declaration.requires))
        // These judge the hours that the collector keeps. A scan has none, and the check's own tests hand them in.
        .filter(|declaration| declaration.needs_hours.is_none())
        .map(|declaration| declaration.id.to_string())
        .collect();
    for demo in Demo::all() {
        let merged = demo.report.refinement.iter().map(|decision| decision.finding.as_str());
        for finding in demo.report.findings.iter().map(|finding| finding.id.as_str()).chain(merged) {
            silent.remove(finding.split(':').next().unwrap());
        }
    }
    // Nothing would tell whether such a check reads more than it declares. Give it a scan in `fixtures.rs`.
    assert!(silent.is_empty(), "{} checks report in no scan: {silent:?}", silent.len());
}
