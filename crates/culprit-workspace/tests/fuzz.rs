//! Property tests over the parsers that read what people paste or point Culprit at: query plans in every format, SQL
//! (redaction, fingerprints, the read-only check, the DDL linter), connection strings and framework query logs.
//! Each property runs on every test run with a fixed case count; for a deeper search, raise it:
//! `PROPTEST_CASES=20000 cargo test --locked -p culprit-workspace --test all fuzz::`.
//! A failing case is shrunk to a minimal input and saved under proptest-regressions/ to be replayed first.

use culprit_model::sql::{fingerprint::fingerprint_for_grammar, redact_sql_for_grammar};
use culprit_portable_roster::engine_ids;
use std::path::Path;

use culprit_model::EngineId;
use proptest::prelude::*;

fn parse_fixture_connection(
    input: &str,
    engine: Option<EngineId>,
    via_ssh: bool,
) -> culprit_model::error::Result<culprit_workspace::ParsedConnection> {
    let home = tempfile::tempdir().unwrap();
    let workspace = culprit_workspace::Workspace::open_in(
        home.path(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    );
    workspace.connections().parse(input, engine, via_ssh)
}

const ENGINES: [EngineId; 5] =
    [engine_ids::MSSQL, engine_ids::POSTGRES, engine_ids::YUGABYTE, engine_ids::MYSQL, engine_ids::SQLITE];

fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").ok().and_then(|c| c.parse().ok()).unwrap_or(cases),
        ..ProptestConfig::default()
    }
}

fn contains_secret(value: &serde_json::Value, secret: &str) -> bool {
    match value {
        serde_json::Value::String(text) => text.contains(secret),
        serde_json::Value::Array(values) => values.iter().any(|value| contains_secret(value, secret)),
        serde_json::Value::Object(fields) => fields.values().any(|value| contains_secret(value, secret)),
        _ => false,
    }
}

fn url_userinfo(value: &str) -> String {
    value.bytes().map(|byte| format!("%{byte:02X}")).collect()
}

/// Every plan the parser tests read: SQL Server XML, PostgreSQL text and JSON, MySQL JSON, tree and EXPLAIN ANALYZE,
/// MariaDB, SQLite, TimescaleDB and YugabyteDB.
pub(crate) fn plan_corpus() -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut out = Vec::new();
    for dir in ["plans", "insights"] {
        for entry in std::fs::read_dir(root.join(dir)).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if name.starts_with("README") || name == "samples.json" {
                continue;
            }
            out.push(std::fs::read_to_string(&path).unwrap());
        }
    }
    out.sort();
    assert!(out.len() > 40, "the plan corpus moved: {} files", out.len());
    out
}

/// One edit to a sample, at a fraction of its length so it applies to any sample.
#[derive(Clone, Debug)]
enum Edit {
    Truncate(f64),
    Delete(f64, usize),
    Duplicate(f64, usize),
    Insert(f64, String),
    Splice(f64, usize, f64, usize),
}

fn edit() -> impl Strategy<Value = Edit> {
    let at = 0.0..1.0f64;
    let piece = prop_oneof![
        Just("<".to_string()),
        Just(">".to_string()),
        Just("\"".to_string()),
        Just("{".to_string()),
        Just("}".to_string()),
        Just("[]".to_string()),
        Just("  ->  ".to_string()),
        Just("\n".to_string()),
        Just("NaN".to_string()),
        Just("-1e309".to_string()),
        Just("\u{0}".to_string()),
        Just("é😀".to_string()),
        "[ -~]{0,12}",
    ];
    prop_oneof![
        at.clone().prop_map(Edit::Truncate),
        (at.clone(), 1..400usize).prop_map(|(a, n)| Edit::Delete(a, n)),
        (at.clone(), 1..400usize).prop_map(|(a, n)| Edit::Duplicate(a, n)),
        (at.clone(), piece).prop_map(|(a, s)| Edit::Insert(a, s)),
        (at.clone(), any::<usize>(), at, 1..400usize).prop_map(|(a, other, from, n)| Edit::Splice(a, other, from, n)),
    ]
}

fn boundary(s: &str, at: f64) -> usize {
    let mut i = ((s.len() as f64) * at) as usize;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i.min(s.len())
}

fn span(s: &str, at: f64, n: usize) -> (usize, usize) {
    let start = boundary(s, at);
    let mut end = (start + n).min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (start, end.max(start))
}

fn mutate(corpus: &[String], sample: usize, edits: &[Edit]) -> String {
    let mut s = corpus[sample % corpus.len()].clone();
    for e in edits {
        match e {
            Edit::Truncate(at) => s.truncate(boundary(&s, *at)),
            Edit::Delete(at, n) => {
                let (a, b) = span(&s, *at, *n);
                s.replace_range(a..b, "");
            }
            Edit::Duplicate(at, n) => {
                let (a, b) = span(&s, *at, *n);
                let copy = s[a..b].to_string();
                s.insert_str(b, &copy);
            }
            Edit::Insert(at, piece) => s.insert_str(boundary(&s, *at), piece),
            Edit::Splice(at, other, from, n) => {
                let source = &corpus[other % corpus.len()];
                let (a, b) = span(source, *from, *n);
                s.insert_str(boundary(&s, *at), &source[a..b]);
            }
        }
    }
    s
}

proptest! {
    #![proptest_config(config(400))]

    /// A damaged plan in any format is read or refused, never a crash, and what is read survives being saved.
    #[test]
    fn a_damaged_plan_is_read_or_refused(sample in any::<usize>(), edits in prop::collection::vec(edit(), 1..6)) {
        let corpus = plan_corpus();
        let text = mutate(&corpus, sample, &edits);
        if let Ok(plan) = crate::fixture_admission::parse_plan_fixture(&text) {
            let json = serde_json::to_string(&plan).expect("a parsed plan serializes");
            let back = culprit_portable_roster::BuiltinPlan::decode_wire(json.as_bytes(), crate::fixture_admission::fixture_roster(), Some(plan.engine_id()))
                .expect("a saved plan reads back under its admitted engine");
            prop_assert_eq!(back.nodes().len(), plan.nodes().len());
        }
    }

    /// Arbitrary text pasted as a plan is refused, never a crash.
    #[test]
    fn arbitrary_text_is_not_a_plan_crash(text in "\\PC{0,400}") {
        let _ = crate::fixture_admission::parse_plan_fixture(&text);
    }
}

/// Exercise both native text readers on the stack available to a worker. The saved JSON reader's
/// stack and depth regressions are in culprit-plans' saved_plan_tests.
#[test]
fn a_deeply_nested_plan_is_refused_not_a_stack_overflow() {
    use culprit_model::plan::MAX_PLAN_DEPTH;

    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            for (format, root, child, indent) in [
                ("mysql-tree", "-> Sort", "-> Sort", 4),
                ("postgres-text", "Sort  (cost=0..1 rows=1 width=4)", "->  Sort", 6),
            ] {
                let mut text = root.to_string();
                for level in 1..MAX_PLAN_DEPTH {
                    text.push_str(&format!("\n{}{child}", " ".repeat(level * indent)));
                }
                let over_limit = format!("{text}\n{}{child}", " ".repeat(MAX_PLAN_DEPTH * indent));
                assert!(over_limit.len() < culprit_plans::MAX_PLAN_BYTES);
                let too_deep = culprit_model::plan::too_deep();
                if format == "mysql-tree" {
                    // The live provider calls the tree reader directly, before the importer's final depth check.
                    let result = culprit_mysql_portable::plan::parse_tree(&over_limit, None, None).map(|p| p.depth());
                    assert_eq!(result.unwrap_err().message, too_deep.message);
                }
                let error = crate::fixture_admission::parse_plan_fixture(&over_limit).unwrap_err();
                assert_eq!(error.code, too_deep.code);
                assert_eq!(
                    error.message,
                    culprit_model::t!(
                        "engine.plans.unreadable",
                        format = culprit_model::i18n::t(
                            culprit_portable_roster::PLAN_REGISTRATIONS
                                .iter()
                                .flat_map(|owner| owner.codecs)
                                .find(|codec| codec.tag == format)
                                .unwrap()
                                .label,
                            &[],
                        ),
                        why = too_deep.message
                    )
                );
                assert_eq!(crate::fixture_admission::parse_plan_fixture(&text).unwrap().depth(), MAX_PLAN_DEPTH);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn deeply_nested_xml_and_json_are_refused() {
    let depth = 20_000;
    let pg_json =
        format!("[{{\"Plan\": {}{}}}]", "{\"Node Type\": \"Hash\", \"Plans\": [".repeat(depth), "]}".repeat(depth));
    let mssql = format!(
        "<ShowPlanXML xmlns=\"http://schemas.microsoft.com/sqlserver/2004/07/showplan\"><BatchSequence><Batch><Statements>\
         <StmtSimple StatementText=\"SELECT 1\"><QueryPlan>{}{}</QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>",
        "<RelOp NodeId=\"1\" PhysicalOp=\"Nested Loops\" LogicalOp=\"Inner Join\" EstimateRows=\"1\"><NestedLoops>"
            .repeat(depth),
        "</NestedLoops></RelOp>".repeat(depth)
    );
    let mysql_json = format!(
        "{{\"query_block\": {{\"select_id\": 1, {}\"table\": {{\"table_name\": \"t\"}}{}}}}}",
        "\"nested_loop\": [{\"query_block\": {".repeat(depth),
        "}}]".repeat(depth)
    );
    for (format, text) in [("pg json", pg_json), ("mssql xml", mssql), ("mysql json", mysql_json)] {
        assert!(text.len() < culprit_plans::MAX_PLAN_BYTES);
        let outcome = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || crate::fixture_admission::parse_plan_fixture(&text).map(|p| p.nodes().len()))
            .unwrap()
            .join()
            .unwrap_or_else(|_| panic!("{format}: the parser panicked"));
        // Read only if it fits a saved scan; every format here nests far deeper, so each is refused.
        assert!(outcome.is_err(), "{format}: a plan {depth} steps deep was read");
    }
}

/// A SQL fragment that is complete on its own (no open quote or comment), to surround a literal with.
fn sql_context() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just("SELECT a, b".to_string()),
            Just(" FROM app.orders o".to_string()),
            Just(" JOIN app.lines l ON l.order_id = o.id".to_string()),
            Just(" /* a comment */".to_string()),
            Just(" -- a line comment\n".to_string()),
            Just(" AND x IN (1, 2, 3)".to_string()),
            Just(" ORDER BY 1".to_string()),
            Just(" WHERE".to_string()),
            Just(" @p1".to_string()),
            Just(" $1".to_string()),
            Just(" ?".to_string()),
            Just("\n\t ".to_string()),
        ],
        0..6,
    )
    .prop_map(|parts| parts.concat())
}

proptest! {
    #![proptest_config(config(600))]

    /// A value in a string or number literal never survives redaction, wherever the statement puts it.
    #[test]
    fn redaction_leaves_no_literal(
        before in sql_context(),
        after in sql_context(),
        secret in "[A-Za-z][A-Za-z0-9]{9,20}",
        number in 100_000_000u64..u64::MAX,
        engine in prop::sample::select(ENGINES.to_vec()),
    ) {
        let sql = format!("{before} WHERE name = '{secret}' AND id = {number}{after}");
        let redacted = redact_sql_for_grammar(&sql, crate::fixture_admission::fixture_engine(&engine).grammar());
        prop_assert!(!redacted.contains(&secret), "{engine:?}: {redacted}");
        prop_assert!(!redacted.contains(&number.to_string()), "{engine:?}: {redacted}");
        prop_assert_eq!(redact_sql_for_grammar(&redacted, crate::fixture_admission::fixture_engine(&engine).grammar()), redacted.clone(), "redacting twice changes nothing");
    }

    /// Statements that differ only in their literal values, signs included, are one statement to the workload. (MySQL's
    /// fingerprint keeps a sign as the digest it is matched against does.)
    #[test]
    fn literals_do_not_change_a_fingerprint(
        before in sql_context(),
        a in "[a-z0-9 ]{0,12}",
        b in "[a-z0-9 ]{0,12}",
        x in any::<i64>(),
        y in any::<i64>(),
        engine in prop::sample::select(vec![engine_ids::MSSQL, engine_ids::POSTGRES, engine_ids::YUGABYTE, engine_ids::SQLITE]),
    ) {
        let one = fingerprint_for_grammar(&format!("{before} WHERE s = '{a}' AND n = {x}"), crate::fixture_admission::fixture_engine(&engine).grammar());
        let two = fingerprint_for_grammar(&format!("{before} WHERE s = '{b}' AND n = {y}"), crate::fixture_admission::fixture_engine(&engine).grammar());
        prop_assert_eq!(one.key, two.key);
    }

    /// A statement that changes data is never taken for a read, whatever comments, case and spacing come before it.
    #[test]
    fn a_write_is_never_read_only(
        lead in prop::collection::vec(prop_oneof![Just(" "), Just("\n"), Just("/* x */"), Just("-- x\n"), Just("\t")], 0..4),
        verb in prop::sample::select(vec!["DELETE FROM app.orders", "delete from app.orders", "UPDATE app.orders SET a = 1", "INSERT INTO app.orders VALUES (1)", "DROP TABLE app.orders", "TRUNCATE TABLE app.orders", "ALTER TABLE app.orders ADD c int", "MERGE INTO app.orders USING s ON 1 = 1 WHEN MATCHED THEN DELETE"]),
        tail in sql_context(),
        engine in prop::sample::select(ENGINES.to_vec()),
    ) {
        let sql = format!("{}{verb}{tail}", lead.concat());
        prop_assert!(!culprit_model::sql::reads_only_for_grammar(&sql, crate::fixture_admission::fixture_engine(&engine)), "{engine:?} took a write for a read: {sql}");
    }

    /// Arbitrary text through the statement checks and the DDL linter: an answer, never a crash.
    #[test]
    fn arbitrary_sql_is_checked_not_a_crash(text in "\\PC{0,300}", engine in prop::sample::select(ENGINES.to_vec())) {
        let _ = culprit_model::sql::check_for_grammar(&text, crate::fixture_admission::fixture_engine(&engine));
        let _ = culprit_model::sql::reads_only_for_grammar(&text, crate::fixture_admission::fixture_engine(&engine));
        let _ = redact_sql_for_grammar(&text, crate::fixture_admission::fixture_engine(&engine).grammar());
        let _ = fingerprint_for_grammar(&text, crate::fixture_admission::fixture_engine(&engine).grammar());
    }

    /// A password in a pasted connection string never comes back in what the form shows.
    #[test]
    fn a_pasted_password_is_never_shown(
        password in prop_oneof![
            "[A-Za-z0-9!#%&*+_.~-]{10,24}",
            ("[A-Za-z0-9]{10,20}", prop::sample::select(vec![".db", ".Db", ".db3", ".sqlite", ".sqlite3"]))
                .prop_map(|(password, extension)| format!("{password}{extension}")),
            ("[A-Za-z0-9]{10,20}", prop::sample::select(vec![";tail", "'quoted", "\"quoted", "\\tail", " two words", "=part"]))
                .prop_map(|(password, suffix)| format!("{password}{suffix}")),
        ],
        user in "[a-z]{3,10}",
        host in "[a-z]{3,10}\\.example",
        style in 0..4usize,
        picked in prop::sample::select(vec![None, Some(engine_ids::SQLITE), Some(engine_ids::POSTGRES), Some(engine_ids::MSSQL), Some(engine_ids::MYSQL), Some(engine_ids::YUGABYTE)]),
    ) {
        let uri_password = url_userinfo(&password);
        let ado_password = password.replace('"', "\"\"");
        let libpq_password = password.replace('\\', "\\\\").replace('\'', "\\'");
        let mut input = match style {
            0 => format!("postgres://{user}:{uri_password}@{host}:5432/shop"),
            1 => format!("mysql://{user}:{uri_password}@{host}/shop"),
            2 => format!("Server=tcp:{host},1433;Database=shop;User ID={user};Password=\"{ado_password}\""),
            _ => format!("host={host} port=5432 dbname=shop user={user} password='{libpq_password}'"),
        };
        if style == 2 {
            let encrypted = format!("{input};Encrypt=True");
            // A file picker leaves server properties with their SQL Server owner. Other
            // server pickers classify options against their own declared dialect.
            if picked.as_ref().is_some_and(|id| id != &engine_ids::MSSQL && id != &engine_ids::SQLITE) {
                let refused = parse_fixture_connection(&encrypted, picked.clone(), false)
                    .err().ok_or_else(|| TestCaseError::fail("foreign Encrypt option was accepted"))?;
                let shown = serde_json::to_value(&refused).unwrap();
                prop_assert!(!contains_secret(&shown, &password));
                prop_assert_eq!(shown, serde_json::to_value(culprit_protocol::connection::unknown_option_error("Encrypt")).unwrap());
            } else {
                input = encrypted;
            }
        }
        let parsed = parse_fixture_connection(&input, picked, false)
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        let shown = serde_json::to_value(&parsed).unwrap();
        prop_assert!(!contains_secret(&shown, &password), "the password came back: {shown}");
        prop_assert!(parsed.has_password, "pasted password was lost for connection style {style}");
    }

    /// Arbitrary text as a connection string: refused or read, never a crash.
    #[test]
    fn arbitrary_connection_text_is_not_a_crash(text in "\\PC{0,200}") {
        let _ = parse_fixture_connection(&text, None, false);
        let _ = parse_fixture_connection(&text, Some(engine_ids::POSTGRES), true);
    }

    /// A damaged framework log (Rails, Django, JSON lines) is read line by line, never a crash.
    #[test]
    fn a_damaged_query_log_is_read_not_a_crash(
        sample in 0..3usize,
        edits in prop::collection::vec(edit(), 1..6),
        engine in prop::sample::select(ENGINES.to_vec()),
    ) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../culprit-querylog/tests/data");
        let logs: Vec<String> = ["rails.log", "django.log", "statements.jsonl"]
            .iter()
            .map(|f| std::fs::read_to_string(root.join(f)).unwrap())
            .collect();
        let text = mutate(&logs, sample, &edits);
        let engine = crate::fixture_admission::fixture_engine(&engine);
        if let Some(mut reader) = culprit_querylog::Reader::detect_for(text.lines(), engine) {
            for line in text.lines() {
                reader.line(line);
            }
            let _ = reader.finish();
        }
    }
}

proptest! {
    #![proptest_config(config(150))]

    /// The DDL linter and its fixes on arbitrary SQL against a real catalog: findings or none, never a crash, and
    /// applying the fixes twice changes nothing more.
    #[test]
    fn the_ddl_linter_answers_arbitrary_sql(before in sql_context(), text in "\\PC{0,200}", after in sql_context()) {
        let snapshot: culprit_core::SnapshotDraft =
            serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
        let sql = format!("{before}{text}{after}");
        let snapshot = crate::fixture_admission::admit_snapshot(&snapshot);
        let _ = culprit_workspace::lint_sql_in(&snapshot, &sql);
        let (fixed, _) = culprit_workspace::apply_sql_fixes_in(&snapshot, &sql).unwrap();
        let (again, applied) = culprit_workspace::apply_sql_fixes_in(&snapshot, &fixed).unwrap();
        prop_assert_eq!(applied, 0, "fixed SQL still had fixes: {}", fixed);
        prop_assert_eq!(again, fixed);
    }
}

/// Found by the fuzzer: 1e309 reads as infinity, which a saved plan writes as `null`, so the plan was read but its
/// scan could never be read back. Such a plan is refused, in whichever format it comes.
#[test]
fn a_number_past_a_double_is_refused_not_saved_unreadable() {
    let refused = [
        "-> Table scan on t  (cost=1e309 rows=1e309)",
        "-> Table scan on t  (cost=0.25 rows=-1e309)",
        "-> Sort\n    -> Scan  (cost=1 rows=1)\n    -> Sort\n        -> Scan  (cost=1 rows=1e309)",
    ];
    for text in refused {
        let error = crate::fixture_admission::parse_plan_fixture(text).unwrap_err();
        assert!(error.message.contains("too large to keep"), "{text}: {}", error.message);
    }
    for text in [
        "Seq Scan on t  (cost=0.00..1e309 rows=1e309 width=4)",
        "-> Table scan on t  (cost=1 rows=1) (actual time=0..1 rows=1e309 loops=1)",
    ] {
        let plan = crate::fixture_admission::parse_plan_fixture(text).unwrap();
        let json = serde_json::to_string(&plan).unwrap();
        assert!(serde_json::from_str::<culprit_portable_roster::BuiltinPlan>(&json).is_ok(), "{text}");
    }
}

#[path = "../../../tests/support/disclosure_both_sides.rs"]
mod disclosure_both_sides;
#[path = "../../../tests/support/disclosure.rs"]
pub(crate) mod disclosure_probe;
#[path = "../../../tests/support/disclosure_snapshot.rs"]
mod disclosure_snapshot;
mod shared_report;

/// Also drive these probes through the binary in culprit-cli/tests/leak.rs, the registered tools in
/// culprit-mcp/src/tools/contract_tests.rs and the sealed capture files in collector-host/src/outbox/tests.rs.
mod leak {
    use super::config;
    use super::disclosure_both_sides::Comparison;
    use super::disclosure_probe::*;
    use super::disclosure_snapshot::{
        engines, is_written, marked_snapshot, marked_snapshot_with_sql, markup_probe, with_passwords,
    };
    use super::shared_report::LISTED;
    use crate::capture_fixtures::mssql_test_ext::{MssqlFact, TaskSpaceSnapshot};
    use culprit_core::{
        ChangeEvent, LiveState, Observation, ObservationBody, QueryProgress, SnapshotDraft,
        facts::EngineFact,
        telemetry::{
            CollectionDescription, TelemetryRecord,
            fixture::cases::{
                CdcCase, ChangeFeedCase, FullTextPopulationCase, GaleraCase, GroupReplicationCase,
                IndexConfigurationCase, IndexedViewsCase, MssqlAgentJobsCase, NumaNodeCase, TableMemoryCase,
            },
        },
    };
    use culprit_model::disclosure::SqlDisclosure;
    use culprit_model::i18n::ReportText;
    use culprit_model::plan::export::ExportOptions;
    use culprit_model::reports::verification::{Verification, VerifiedFinding, VerifyStatus};
    use culprit_model::sql::redact_sql_for_grammar;
    use culprit_model::{
        EngineId, LocalizedText, MeasurementScope, NativeActivityIdentity, NativeIdentity,
        changes::{ChangeStatus, QueryChange},
        coverage::{SourceOutcome, SourceState},
        deadlock::{Deadlock, DeadlockProcess, DeadlockReport, DeadlockResource},
        events::{EventAction, EventKind, EventLink, EventSource},
        identity::{CaptureIdentity, CaptureRevision, DatabaseIdentity},
        plan::{ActivityClient, PayloadUnavailable},
        resources::{CleanupHolder, TransactionActivity},
        workload::TimelineSource,
    };
    use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;
    use culprit_portable_roster::engine_ids;
    use culprit_postgres_knowledge::facts as postgres;
    use culprit_postgres_knowledge::facts::PostgresFact;
    use culprit_postgres_knowledge::retention::{
        CleanupHorizon, RetentionCoverage, RetentionHorizon, RetentionObservation, RetentionSnapshot,
        RetentionSourceCoverage,
    };
    use culprit_workspace::export::{report_html_in, report_markdown_in, verification_markdown};
    use culprit_workspace::presentation::disclosure::{self, index_advice, query_progress};
    use proptest::prelude::*;
    use std::collections::BTreeMap;

    const UUID: &str = "deadbeef-1234-5678-9abc-def012345678";
    /// A database that a statement names where a headline cuts the statement off.
    const NAMED_DB: &str = "canary_shop_db";
    // Include the token budget before a trailing ellipsis as well as the complete preview budget.
    // The upper bounds include MCP query/plan text (400, 2000) and the audit log (2048).
    const CLIP_LENGTHS: &[usize] =
        &[59, 60, 89, 90, 99, 100, 120, 128, 140, 159, 160, 200, 240, 256, 300, 400, 512, 1024, 1500, 2000, 2048, 4000];

    fn opposite(statement: &str, other: &str) -> Deadlock {
        let process = |id: &str, session: &str, sql: &str| DeadlockProcess {
            id: id.into(),
            session: Some(session.into()),
            statement: Some(sql.into()),
            login: Some(LOGIN.into()),
            host: Some(HOST.into()),
            application: Some(stored_client()),
            database: Some(DATABASE.into()),
            ..Default::default()
        };
        Deadlock::new(
            "pasted",
            None,
            vec![process("p1", "11", statement), process("p2", "12", other)],
            vec![
                DeadlockResource {
                    id: "r1".into(),
                    kind: "keylock".into(),
                    object: Some(format!("{SCHEMA}.{TABLE}")),
                    ..Default::default()
                },
                DeadlockResource {
                    id: "r2".into(),
                    kind: "keylock".into(),
                    object: Some(format!("{SCHEMA}.{COLUMN}")),
                    ..Default::default()
                },
            ],
        )
    }

    fn corpus_sql() -> Vec<(&'static str, String)> {
        let uuid_at = format!("{}{UUID}", "x".repeat(53));
        let tag_at = format!("{}$secret_tag$body$secret_tag$", "y".repeat(50));
        vec![
            (
                "canary_shop_db",
                format!("SELECT a, b, c, d, e, f, g, h, i, j, k FROM {NAMED_DB}.public.orders WHERE x = 1"),
            ),
            ("deadbeef", uuid_at),
            ("secret_tag", tag_at),
        ]
    }

    #[derive(Default)]
    struct Hits {
        rows: Vec<String>,
        // Refusing one surface must not be hidden by admitting another.
        accepted: BTreeMap<&'static str, usize>,
    }

    fn assert_private(surface: &str, engine: &str, output: &str) {
        assert_eq!(violation(output), None, "{surface} | {engine}");
        // Fixed replay inputs include supplied markup.
        for marker in [UUID, "secret_tag", "zzq<img9m", "zzq](http://evil9m"] {
            assert_eq!(window(output, marker), None, "{surface} | {engine} | {marker}");
        }
    }

    impl Hits {
        fn output(&mut self, surface: &'static str, engine: &str, text: &str) {
            assert_private(surface, engine, text);
            *self.accepted.entry(surface).or_default() += 1;
        }

        fn refusal(&mut self, surface: &'static str, engine: &str, error: &culprit_model::error::Error) {
            self.accepted.entry(surface).or_default();
            assert_private(surface, engine, &serde_json::to_string(error).unwrap());
        }

        fn document(&mut self, surface: &'static str, engine: &str, result: culprit_model::error::Result<String>) {
            match result {
                Ok(document) => self.output(surface, engine, &document),
                Err(error) => self.refusal(surface, engine, &error),
            }
        }

        fn project<T: serde::Serialize>(
            &mut self,
            surface: &'static str,
            engine: &str,
            source: T,
            redact: impl Fn(T) -> culprit_model::error::Result<T>,
        ) {
            let first = match redact(source) {
                Ok(first) => first,
                Err(error) => return self.refusal(surface, engine, &error),
            };
            let json = serde_json::to_string(&first).unwrap();
            serde_json::from_str::<serde_json::Value>(&json).expect("well-formed public JSON");
            self.output(surface, engine, &json);
            let second =
                redact(first).unwrap_or_else(|error| panic!("{surface} | {engine} | replay refused: {error:?}"));
            if serde_json::to_string(&second).unwrap() != json {
                self.rows.push(format!("{surface} | {engine} | second redaction changed the output"));
            }
        }

        fn finish(self, cases: usize) {
            for surface in [
                "snapshot-wire",
                "query-progress",
                "live",
                "live-blocking",
                "changes",
                "index-advice",
                "verification-json",
                "verification-markdown",
                "verification-of-two-scans",
                "plan-insights",
                "plan-comparison",
                "dashboard",
                "report-markdown",
                "report-html",
                "share-json",
                #[cfg(feature = "notify")]
                "alert",
            ] {
                assert!(self.accepted.contains_key(surface), "missing disclosure surface {surface}");
            }
            for (surface, accepted) in self.accepted {
                assert!(accepted * 2 >= cases, "{surface}: only {accepted}/{cases} engines admitted");
            }
            assert!(self.rows.is_empty(), "{}", self.rows.join("\n"));
        }
    }

    /// Findings name a session statement by its own text, here behind a comment on a line of its own, and any other
    /// statement by its table.
    fn plant_titles(snapshot: &mut SnapshotDraft) {
        plant_title(snapshot, 1, format!("-- x\n{}", session_statement()));
        for (at, statement) in value_like_a_table().into_iter().enumerate() {
            plant_title(snapshot, 2 + at, statement);
        }
    }

    fn plant_title(snapshot: &mut SnapshotDraft, at: usize, statement: String) {
        let workload = snapshot.workload.as_mut().unwrap();
        let query = &mut workload.queries[at];
        query.text = statement;
        (query.object_name, query.resolved_write_target) = (None, None);
        (query.plan, query.trend) = (None, None);
        query.plans.clear();
        workload.total_time_ms += 100_000.0 - query.total_time_ms;
        // Fifty runs of two seconds among many that take almost nothing.
        (query.executions, query.total_time_ms, query.mean_time_ms) = (10_000.0, 100_000.0, 10.0);
        (query.max_time_ms, query.stddev_time_ms) = (Some(2_000.0), Some(200.0));
    }

    fn session_statement() -> String {
        format!("SET app.tenant = {VALUE}")
    }

    /// The value follows FROM in a literal and in a comment, and UPDATE behind a WITH list, where it reads like the name
    /// of a table.
    fn value_like_a_table() -> [String; 3] {
        [
            format!("SELECT 'gift from {VALUE}' AS note\nFROM {TABLE}"),
            format!("SELECT /* sent from {VALUE} */ {COLUMN} FROM {TABLE}"),
            format!("WITH a AS (SELECT 1 /* it's */) SELECT ') update {VALUE} set' AS note FROM {TABLE}"),
        ]
    }

    fn plant(engine: &EngineId, sql: &str) -> SnapshotDraft {
        let mut snapshot = marked_snapshot_with_sql(engine, sql.to_owned());
        let mut deadlocks = vec![opposite(sql, &format!("UPDATE {TABLE} SET {COLUMN} = '{VALUE}'"))];
        for (_, statement) in corpus_sql() {
            deadlocks.push(opposite(&statement, "SELECT 1"));
        }
        let owner = crate::fixture_admission::fixture_engine(engine);
        for deadlock in &mut deadlocks {
            culprit_model::deadlock::classify_in(owner.spec(), deadlock);
        }
        snapshot.deadlocks = Some(DeadlockReport {
            scope: Some(MeasurementScope::Database),
            deadlocks,
            source: "leak-harness".into(),
            since_hours: 1.0,
            ..Default::default()
        });
        plant_clients(engine, &mut snapshot);
        plant_titles(&mut snapshot);
        snapshot
    }

    /// Reads that a report holds as a whole. They hold names, clocks and counts, so a shared copy keeps them.
    fn add_whole_reads(engine: &EngineId, snapshot: &mut SnapshotDraft) {
        use crate::capture_fixtures::*;
        use culprit_core::EngineReportKind;
        use culprit_mssql::facts::scan as mssql;
        use culprit_mysql_knowledge::own_reports::MysqlReportKind;
        let jobs = |(source, records): (CollectionDescription, Vec<TelemetryRecord>)| {
            let rows = records.into_iter().map(|row| match row {
                TelemetryRecord::Operational(row) => row,
                _ => panic!("not a job"),
            });
            Some(EngineFact::jobs_from_source(&source, rows.collect(), true).unwrap())
        };
        if engine == &engine_ids::MSSQL {
            let filtered = |(source, mut rows): (CollectionDescription, Vec<TelemetryRecord>)| {
                index_configuration::plant_filter(&mut rows, &format!("([Status]=N'{VALUE}')"));
                (source, rows)
            };
            for (sequence, (area, (source, rows))) in [
                (mssql::SavedOriginals::TableMemory, table_memory::table_memory_evidence(TableMemoryCase::Exact)),
                (
                    mssql::SavedOriginals::FullTextPopulations,
                    full_text_populations::full_text_population_evidence(FullTextPopulationCase::Processing),
                ),
                (
                    mssql::SavedOriginals::IndexedViews,
                    filtered(indexed_views::indexed_views_evidence(IndexedViewsCase::Present)),
                ),
                (
                    mssql::SavedOriginals::IndexConfigurations,
                    filtered(index_configuration::index_configuration_evidence(IndexConfigurationCase::Mixed)),
                ),
                (mssql::SavedOriginals::NumaNodes, numa_nodes::numa_node_evidence(NumaNodeCase::PartialMemory)),
            ]
            .into_iter()
            .enumerate()
            {
                area.append(snapshot, Box::new(captured_read(source, rows, sequence + 1))).unwrap();
            }
            for (family, (source, rows)) in [
                (MssqlChangeCaptureFamily::Cdc, cdc::cdc_evidence(CdcCase::ErrorAndProgress)),
                (
                    MssqlChangeCaptureFamily::ChangeFeed,
                    change_feed::change_feed_evidence(ChangeFeedCase::ProgressAndError),
                ),
            ] {
                let read = Box::new(captured_read(source, rows, 1));
                mssql::append_change_capture(snapshot, family, read).unwrap();
            }
            snapshot
                .set_jobs_fact(jobs(mssql_agent_jobs::mssql_agent_jobs_evidence(MssqlAgentJobsCase::Failed)))
                .unwrap();
            let cpu = serde_json::from_str(include_str!("../../../fixtures/process-cpu.sample.json")).unwrap();
            snapshot.pressure.as_mut().unwrap().native.resource_counters.get_or_insert_default().push(cpu);
        } else if engine == &engine_ids::MYSQL {
            let keep = |kind, snapshot: &mut _, read: culprit_core::telemetry::CapturedOperationalRead| {
                let dataset = read.description.observation.snapshot().unwrap().dataset;
                EngineReportKind::Mysql(kind).keep(dataset).unwrap()(snapshot, Box::new(read)).unwrap()
            };
            let (source, rows) = group_replication::group_replication_evidence(GroupReplicationCase::Queued);
            keep(MysqlReportKind::GroupReplication, snapshot, captured_read(source, rows, 1));
            let (source, rows) = galera::galera_evidence(GaleraCase::Queued);
            keep(MysqlReportKind::Galera, snapshot, captured_read(source, rows, 2));
            snapshot.set_jobs_fact(jobs(mysql_events::mysql_events_evidence_cases().remove(0))).unwrap();
        } else if engine == &engine_ids::POSTGRES {
            let read = serde_json::json!({
                "settings_context": {"format": "postgres-settings", "version": "180006"},
                "observations": [{
                    "source": "pg_settings", "namespace": "pg_catalog.pg_settings", "name": "application_name",
                    "scope": "session", "nature": "configuration", "value": reported_client(),
                    "value_in_use": reported_client(), "value_for_secondary": null, "unit": null,
                    "native_context": "user", "native_source": "client", "pending_restart": false,
                    "native_is_default": null, "default_value": "", "default_source": "native-value",
                }],
                "population_complete": false,
                "acquisition": {
                    "state": "unqualified", "before": null, "after": null, "reason": "context-unavailable",
                },
            });
            let read = EngineFact::Postgres(PostgresFact::SettingsRead(serde_json::from_value(read).unwrap()));
            let read = Observation::database(culprit_model::coverage::sources::SETTINGS, ObservationBody::Engine(read));
            snapshot.observations.push(read);
        }
    }

    /// A client also reaches a report through the request that a task works for and the session that keeps old rows.
    fn plant_clients(engine: &EngineId, snapshot: &mut SnapshotDraft) {
        let client = Some(ActivityClient {
            application: Some(stored_client()),
            user: Some(LOGIN.into()),
            host: Some(HOST.into()),
        });
        if engine == &engine_ids::MSSQL {
            let (read, tasks) = crate::capture_fixtures::task_space::task_space_evidence_cases().remove(0);
            let Some(TelemetryRecord::Operational(task)) = tasks.into_iter().next() else {
                panic!("no task in the fixture")
            };
            let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::TaskSpace(mut space))) = task.body else {
                panic!("another fact in the task fixture")
            };
            let request = space.request.as_mut().unwrap();
            request.client = client;
            request.database = Some(DATABASE.into());
            let read = read.observation.snapshot().unwrap();
            snapshot.sources.push(SourceOutcome {
                source: culprit_model::SourceId::parse(space.source.as_str()).unwrap(),
                state: SourceState::Collected,
                reason: None,
            });
            let tasks = TaskSpaceSnapshot {
                source: space.source.clone(),
                observed_from: read.observed_from.clone(),
                observed_until: read.observed_until.clone(),
                observations: vec![*space],
            };
            culprit_mssql::facts::scan::set_task_space(snapshot, Some(tasks)).unwrap();
        } else if engine == &engine_ids::POSTGRES {
            let source = "pg_stat_activity";
            let read = RetentionSnapshot {
                coverage: RetentionCoverage {
                    native_sources: vec![source.into()],
                    qualified_horizons: vec![CleanupHorizon::Data],
                },
                sources: vec![RetentionSourceCoverage { source: source.into(), state: SourceState::Collected }],
                holders: vec![RetentionObservation {
                    source: source.into(),
                    identity: NativeIdentity::new(source).qualified("native_id", SESSION),
                    observed_at: snapshot.taken_at.clone(),
                    scope: MeasurementScope::Database,
                    holder: CleanupHolder::Session,
                    name: SESSION.into(),
                    horizons: vec![RetentionHorizon {
                        protects: vec![CleanupHorizon::Data],
                        native_name: "xmin".into(),
                        native_value: "100".into(),
                        transactions_behind: Some(culprit_model::Counter::new(50_000_000)),
                    }],
                    session: Some(NativeActivityIdentity {
                        id: SESSION.into(),
                        generation: "2026-01-01T00:00:00.000001Z".into(),
                    }),
                    unresolved_session_id: None,
                    transaction: None,
                    query: None,
                    client,
                    activity: TransactionActivity::IdleInTransaction,
                    native_state: None,
                    age_seconds: Some(7_200.0),
                    database: Some(DATABASE.into()),
                    code_ownership: PayloadUnavailable::NotCollected,
                }],
            };
            postgres::scan::set_retention(snapshot, Some(read)).unwrap();
        }
    }

    fn disclosure_outputs(hits: &mut Hits, engine: &EngineId, sql: &str, roster: &culprit_model::Roster) {
        let owner = crate::fixture_admission::fixture_engine(engine);
        let policy = SqlDisclosure::redacted(owner);
        let label = engine.as_str();

        let mut progress = QueryProgress::unobserved(LOGIN, engine.clone(), "2026-01-01T00:00:00Z".into());
        progress.statement = Some(sql.into());
        progress.note = Some(ReportText::display_only(format!("progress {VALUE}")));
        hits.project("query-progress", label, progress, |mut progress| {
            query_progress(&mut progress, policy, roster)?;
            Ok(progress)
        });

        let changes = culprit_core::Changes {
            connection: "shop".into(),
            engine: engine.clone(),
            source: TimelineSource::Scans,
            population: None,
            baseline: culprit_model::changes::Period {
                start: "2026-01-01T00:00:00Z".into(),
                end: "2026-01-02T00:00:00Z".into(),
            },
            recent: culprit_model::changes::Period {
                start: "2026-01-02T00:00:00Z".into(),
                end: "2026-01-03T00:00:00Z".into(),
            },
            baseline_total: Default::default(),
            recent_total: Default::default(),
            workload: None,
            baseline_coverage: 1.0,
            recent_recorded: true,
            min_executions: 1.0,
            threshold: 1.5,
            summary: ReportText::display_only(format!("summary {VALUE}")),
            queries: vec![QueryChange {
                query_id: "q".into(),
                text: sql.into(),
                object_name: Some(format!("{LEAD}.{SCHEMA}.{TABLE}")),
                status: ChangeStatus::Regressed,
                baseline: None,
                recent: None,
                ratio: None,
                impact_ms: 1.0,
                recent_share: 0.1,
                plan_switch: None,
                same_plan: false,
                headline: ReportText::display_only(format!("headline {VALUE}")),
                reason: Some(ReportText::display_only(format!("reason {VALUE}"))),
                context: vec![EventLink {
                    event: "e1".into(),
                    why: ReportText::display_only(format!("reads {SCHEMA}.{TABLE} {VALUE}")),
                    strong: true,
                }],
            }],
            unchanged: 0,
            notes: vec![ReportText::display_only(format!("note {VALUE}"))],
            periods_from_scans: Some(ReportText::display_only(format!("periods {VALUE}"))),
            events: vec![ChangeEvent {
                id: "e1".into(),
                kind: EventKind::Table,
                source: EventSource::Database,
                action: Some(EventAction::Changed),
                at: "2026-01-02T00:00:00Z".into(),
                after: None,
                until: None,
                title: LocalizedText::engine(format!("title {VALUE}")),
                detail: Some(LocalizedText::engine(format!("detail {VALUE}"))),
                table: Some(culprit_model::events::EventTable::new(SCHEMA, TABLE)),
                object: Some(LOGIN.into()),
                minor: false,
                by: Some(LOGIN.into()),
                mark_id: Some(LOGIN.into()),
                job_execution: None,
            }],
        };
        let session = serde_json::json!({
            "id": SESSION, "state": "running", "sql": sql, "user": LOGIN, "host": HOST, "database": DATABASE,
            "command": "SELECT",
        });
        let mut live: LiveState = serde_json::from_value(serde_json::json!({
            "sessions": [session], "notes": [VALUE], "idle_in_transaction": [SESSION], "waits": [],
            "taken_at": "2026-01-01T00:00:00Z", "session_actions": [], "blocking": null,
        }))
        .unwrap();
        live.sessions[0].application = Some(reported_client().into());
        hits.project("live", label, live, |mut live| {
            disclosure::live(&mut live, policy);
            let missing =
                hidden_names(&serde_json::to_string(&live).unwrap(), &[DATABASE, LOGIN, SHOWN_CLIENT, HOST, SESSION]);
            assert!(missing.is_empty(), "live | {label} | hid {missing:?}");
            Ok(live)
        });
        live_blocking(hits, engine, sql);

        hits.project("changes", label, changes, |mut changes| {
            disclosure::changes(&mut changes, policy, roster)?;
            Ok(changes)
        });

        let advice = culprit_model::reports::advice::IndexAdvice {
            connection: "shop".into(),
            engine: Some(engine.clone()),
            taken_at: "2026-01-01T00:00:00Z".into(),
            counters: format!("counters {VALUE}").into(),
            rewrites: Vec::new(),
            notes: vec![format!("note {VALUE}").into()],
            unjudged: vec![],
            candidates: vec![culprit_model::reports::advice::IndexCandidate {
                schema: SCHEMA.into(),
                table: TABLE.into(),
                keys: vec![COLUMN.into()],
                include: vec![],
                source: culprit_model::reports::advice::CandidateSource::PlanScan,
                reason: format!("because {VALUE}").into(),
                sql: Some(culprit_model::SuggestedSql::user_statement(sql)),
                filter: Some(format!("{COLUMN} = '{VALUE}'")),
                widens: None,
                queries: vec![culprit_model::reports::advice::AdviceQuery {
                    id: "q".into(),
                    text: sql.into(),
                    share: None,
                    runs_per_day: None,
                }],
                requests: vec![],
                db_time_share: None,
                lookups: None,
                estimated_improvement: None,
                table_rows: None,
                writes_per_day: None,
                write_cost: None,
                verify: vec![],
                finding_id: None,
            }],
            ..Default::default()
        };
        hits.project("index-advice", label, advice, |mut advice| {
            index_advice(&mut advice, policy, roster)?;
            Ok(advice)
        });
    }

    /// The lock and the statements hold values, and the sentences about who waits for whom are written from both.
    fn live_blocking(hits: &mut Hits, engine: &EngineId, sql: &str) {
        let owner = crate::fixture_admission::fixture_engine(engine);
        let session = |id: &str, blocked_by: Option<&str>| {
            serde_json::json!({
                "id": id, "state": "running", "sql": sql, "user": LOGIN, "host": HOST, "database": DATABASE,
                "blocked_by": blocked_by, "waiting_on_lock": blocked_by.is_some(), "wait_ms": 30_000.0,
                "wait": blocked_by.map(|_| "LCK_M_U"), "elapsed_ms": 48_000.0, "transaction_ms": 49_000.0,
            })
        };
        let sessions: Vec<culprit_protocol::Session> =
            serde_json::from_value(serde_json::json!([session(SESSION, None), session("4218", Some(SESSION))]))
                .unwrap();
        let lock = culprit_core::LockWait {
            session: "4218".into(),
            mode: Some("U".into()),
            resource: Some(format!("KEY: {VALUE}")),
            object: Some(format!("{SCHEMA}.{TABLE}")),
            index: Some(COLUMN.into()),
            native: None,
        };
        let blocking = culprit_core::blocking::analyze_in(owner.spec(), &sessions, &[lock], &[]).unwrap();
        let told = |live: &LiveState| {
            let chain = &live.blocking.as_ref().unwrap().chains[0];
            let waits = chain.tree.children[0].waits_for.clone();
            [Some(chain.headline.clone()), Some(chain.advice.clone()), waits].map(|text| text.map(|t| t.to_string()))
        };
        let mut live: LiveState = serde_json::from_value(serde_json::json!({
            "sessions": sessions, "notes": [], "idle_in_transaction": [], "waits": [],
            "taken_at": "2026-01-01T00:00:00Z", "session_actions": [], "blocking": null,
        }))
        .unwrap();
        live.blocking = Some(blocking);
        let whole = told(&live);
        hits.project("live-blocking", engine.as_str(), live, |mut live| {
            disclosure::live(&mut live, SqlDisclosure::redacted(owner));
            assert_eq!(told(&live), whole, "{}", engine.as_str());
            Ok(live)
        });
    }

    /// The titles and notes of a real comparison, with a value in the one text that an engine wrote.
    fn verification_of(hits: &mut Hits, engine: &EngineId, before: &culprit_core::Report) {
        let owner = crate::fixture_admission::fixture_engine(engine);
        let mut after = before.clone();
        after.findings.pop();
        after.findings[0].impact.label = VALUE.into();
        let (identities, _) = disclosure::VerificationIdentities::resolve(owner, before, &after, &[], true);
        let mut verification = culprit_core::compare_reports(before, &after, &[]);
        disclosure::redact_verification(&mut verification, Some(&identities));
        assert!(verification.findings.iter().any(|finding| finding.title.as_str() != "…"));
        hits.output(
            "verification-of-two-scans",
            engine.as_str(),
            &format!(
                "{}\n{}",
                serde_json::to_string(&verification).unwrap(),
                verification_markdown(&verification, &ExportOptions::of_masked(Vec::new()))
            ),
        );
    }

    /// The dashboard as the owner of the data has it, and its shared copy.
    fn dashboards(report: &culprit_core::ResolvedReport<'_>) -> [serde_json::Value; 2] {
        use culprit_workspace::presentation::dashboard::project;
        let whole = culprit_workspace::dashboard_report_in(report);
        let mut shared = whole.clone();
        let engine = report.snapshot().engine();
        project(&mut shared, engine, SqlDisclosure::redacted(engine)).unwrap();
        [&whole, &shared].map(|dashboard| serde_json::to_value(dashboard).unwrap())
    }

    /// What Culprit says about a plan and about the difference between two, for every plan of the report.
    fn plans_of(hits: &mut Hits, engine: &EngineId, report: &culprit_core::Report) {
        use culprit_model::plan::export::{ExportFormat, ExportNote};
        let policy = SqlDisclosure::redacted(crate::fixture_admission::fixture_engine(engine));
        let queries = &report.snapshot.workload.as_ref().unwrap().queries;
        let sample = crate::plan_boundary::fixture::clickhouse_sample();
        let mut plans: Vec<_> = queries.iter().filter_map(|query| query.plan.as_ref()).collect();
        if engine == &engine_ids::CLICKHOUSE {
            plans.push(&sample);
        }
        for plan in &plans {
            if let Some(mut insights) = plan.insights.clone() {
                if let Some(item) = insights.items.first_mut() {
                    item.detail = culprit_model::i18n::Message::Text { text: VALUE.into() }.into();
                }
                culprit_model::disclosure::project_insights(&mut insights, policy).unwrap();
                hits.output("plan-insights", engine.as_str(), &serde_json::to_string(&insights).unwrap());
            }
        }
        let mut options = ExportOptions::default();
        options.notes.push(ExportNote { title: format!("seen for '{VALUE}'"), detail: None, fix: None, node: None });
        // An engine's report with a single plan compares it with a run that read more rows.
        let mut slower = plans[0].clone();
        crate::plan_boundary::fixture::edit(&mut slower, |plan| {
            plan.root.act_rows = Some(plan.root.act_rows.unwrap_or(1.0) * 1_000.0);
        });
        for (at, before) in plans.iter().enumerate() {
            let after = plans.get(at + 1).copied().unwrap_or(&slower);
            for format in [ExportFormat::Markdown, ExportFormat::Html] {
                // A caller names a plan in their own words, and a value in quotes is hidden there too.
                let caption = format!("Plan for '{VALUE}'");
                let (before, after) = ((*before, "Before"), (after, caption.as_str()));
                let file = crate::fixture_admission::fixture_diff_file(before, after, format, &options, "now");
                hits.document("plan-comparison", engine.as_str(), file.map(|file| file.contents));
            }
        }
    }

    #[cfg(feature = "notify")]
    fn alert_json(engine: &EngineId, sql: &str, roster: &culprit_model::Roster) -> String {
        let event = culprit_notify::RedactedAlertEvent {
            dedup_key: format!("leak-harness-{TENANT}"),
            category: culprit_notify::AlertCategory::HighFinding,
            transition: culprit_notify::AlertTransition::Triggered,
            severity: culprit_notify::AlertSeverity::High,
            engine: Some(engine.clone()),
            resource_alias: SERVER.into(),
            database_name: Some(DATABASE.into()),
            environment: Some(TENANT.into()),
            headline: format!("headline {VALUE} {LOGIN}"),
            summary: format!("summary {VALUE} {TABLE}"),
            statement: Some(culprit_notify::AlertedStatement::Comparison { sql: sql.into() }),
            course: None,
            victim_summary: Some(format!("victim {VALUE}")),
            developer_action: Some(format!("action {VALUE}")),
            verification: Some(format!("verify {VALUE}")),
            proximity_marks: vec![format!("mark {VALUE}")],
            observed_at: "2026-01-01T00:00:00Z".into(),
            deep_link: Some(format!("https://{HOST}/alerts/{DATABASE}")),
        };
        let first = serde_json::to_string(&event.sanitized_in(roster)).unwrap();
        // An alert goes to a service outside, so it names the resource and the database and nothing else.
        assert!(hidden_names(&first, &[SERVER, DATABASE]).is_empty(), "{first}");
        for name in [LOGIN, TENANT, HOST] {
            assert_eq!(window(&first, name), None, "alert | {name}");
        }
        let replay: culprit_notify::RedactedAlertEvent = serde_json::from_str(&first).unwrap();
        assert_eq!(first, serde_json::to_string(&replay.sanitized_in(roster)).unwrap());
        first
    }

    fn publish_all(hits: &mut Hits, engine: &EngineId, sql: &str) {
        let roster = crate::fixture_admission::fixture_roster();
        let options = ExportOptions::default();
        let label = engine.as_str();
        let snapshot = plant(engine, sql);
        hits.project("snapshot-wire", label, snapshot.clone(), |snapshot| {
            let admitted = culprit_core::ResolvedSnapshot::resolve(&snapshot, roster)?;
            culprit_core::redact::redact_snapshot_in(&admitted)
        });
        disclosure_outputs(hits, engine, sql, roster);

        let verification = Verification {
            connection: "shop".into(),
            before_report_id: None,
            after_report_id: None,
            before_taken_at: "2026-01-01T00:00:00Z".into(),
            after_taken_at: "2026-01-02T00:00:00Z".into(),
            summary: ReportText::display_only(format!("checked {VALUE}")),
            findings: vec![VerifiedFinding {
                id: format!("check:{TABLE}"),
                title: ReportText::display_only(format!("{TABLE} holds {VALUE}")),
                status: VerifyStatus::StillPresent,
                before: Some(ReportText::display_only(VALUE)),
                after: None,
                note: Some(ReportText::display_only(markup_probe())),
            }],
            new_findings: vec![],
        };
        hits.output("verification-markdown", label, &verification_markdown(&verification, &options));
        hits.project("verification-json", label, verification, |mut verification| {
            disclosure::redact_verification(&mut verification, None);
            Ok(verification)
        });

        match culprit_core::analysis::analyze_admitted(snapshot, &[], roster, roster.require(engine).unwrap()) {
            Ok(report) => {
                let admitted = culprit_core::ResolvedReport::resolve(&report, roster).unwrap();
                hits.document("report-markdown", label, report_markdown_in(&admitted, &options));
                hits.document("report-html", label, report_html_in(&admitted, &options));
                hits.output("dashboard", label, &dashboards(&admitted)[1].to_string());
                verification_of(hits, engine, &report);
                let advice = culprit_core::analysis::index_advice_in(&admitted);
                hits.project("index-advice-of-a-scan", label, advice, |mut advice| {
                    let owner = roster.require(engine)?;
                    index_advice(&mut advice, SqlDisclosure::redacted(owner), roster)?;
                    Ok(advice)
                });
                plans_of(hits, engine, &report);
                hits.project("share-json", label, report, |report| {
                    let admitted = culprit_core::ResolvedReport::resolve(&report, roster)?;
                    disclosure::report(&admitted)
                });
            }
            Err(error) => {
                for surface in ["dashboard", "report-markdown", "report-html", "share-json"] {
                    hits.refusal(surface, label, &error);
                }
            }
        }

        #[cfg(feature = "notify")]
        hits.output("alert", label, &alert_json(engine, sql, roster));
    }

    #[test]
    fn a_hex_marker_is_found_everywhere_but_not_by_chance_in_a_random_id() {
        let found = |text: &str| violation(text).is_some();
        let (id, digest) = ("0123456789abcdef".repeat(2), "0123456789abcdef".repeat(4));
        for end in 6..=HEX.len() {
            let part = &HEX[end - 6..end];
            for text in [format!("0x{part}"), format!("x'{part}'"), format!("a{part}z"), format!("{part}{id}")] {
                assert!(found(&text), "{text}");
            }
            for random in [&id, &digest] {
                let id = format!("{}{part}", &random[6..]);
                assert!(!found(&format!("{{\"record_id\":\"{id}\"}}")), "{id}");
            }
        }
        for random in [&id, &digest] {
            assert!(
                found(&format!("{}{HEX}", &random[HEX.len()..])),
                "a whole value inside something shaped like an ID"
            );
            assert!(found(&format!("{}{}", &random[12..], &HEX[..12])), "most of a value");
        }
        for value in [VALUE, TAG] {
            for end in 6..=value.len() {
                assert!(found(&format!("a{}z", &value[end - 6..end])), "{value}");
            }
        }
    }

    #[test]
    fn private_values_never_leave_an_output() {
        let mut hits = Hits::default();
        for engine in engines() {
            publish_all(&mut hits, &engine, &planted_sql());
        }
        hits.finish(engines().len());
    }

    #[test]
    fn a_shared_title_names_a_statement_without_its_value() {
        let roster = crate::fixture_admission::fixture_roster();
        let mut found = Vec::new();
        for engine in engines() {
            let owner = roster.require(&engine).unwrap();
            let snapshot = plant(&engine, &planted_sql());
            let report = culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap();
            let shared = disclosure::report(&culprit_core::ResolvedReport::resolve(&report, roster).unwrap()).unwrap();
            let title = |report: &culprit_core::Report, at: usize| {
                let query = &report.snapshot.workload.as_ref().unwrap().queries[at].id;
                let mut found = report.findings.iter().filter(|finding| finding.check == "unstable-query");
                Some(found.find(|finding| finding.subject.name == *query)?.title.clone())
            };
            let Some(full) = title(&report, 1) else { continue };
            let safe = redact_sql_for_grammar(&session_statement(), owner.grammar());
            assert_eq!(violation(&safe), None);
            assert!(full.contains(&session_statement()), "{}: {full}", engine.as_str());
            let shared_title = title(&shared, 1).unwrap();
            assert_eq!(shared_title, full.replace(&session_statement(), &safe), "{}", engine.as_str());
            for at in [2, 3, 4] {
                let full = title(&report, at).unwrap();
                assert!(full.contains(&format!("read from {TABLE}")), "{}: {full}", engine.as_str());
                assert_eq!(title(&shared, at).unwrap(), full, "{}", engine.as_str());
            }
            found.push(engine);
        }
        assert!(found.contains(&engine_ids::POSTGRES), "{found:?}");
    }

    /// A pool's statement holds no value, or one that the grammar takes out: its name isn't hidden whole.
    #[test]
    fn a_shared_copy_still_names_the_statement_of_a_pool() {
        for engine in engines() {
            let grammar = crate::fixture_admission::fixture_engine(&engine).grammar();
            let shared = |statement| {
                let name = culprit_check_kit::statement_handle::statement_handle(statement, grammar);
                culprit_model::redact::shown_argument("statement", &name, grammar).unwrap()
            };
            for whole in ["BEGIN", "COMMIT", "END", "DISCARD ALL"] {
                assert_eq!(shared(whole), whole, "{}", engine.as_str());
            }
            assert_eq!(shared("SELECT 1"), "SELECT ?", "{}", engine.as_str());
        }
    }

    /// The owner of the data sees its values, and the names of the clients without a password in them.
    #[test]
    fn a_saved_scan_shows_nobody_a_password() {
        struct Everything;
        impl culprit_model::disclosure::QueryAccess for Everything {
            fn allows_original_sql(&self, _: &EngineId) -> bool {
                true
            }
        }
        let roster = crate::fixture_admission::fixture_roster();
        for engine in engines() {
            let owner = roster.require(&engine).unwrap();
            let saved = serde_json::to_value(plant(&engine, &planted_sql())).unwrap();
            let snapshot: SnapshotDraft = serde_json::from_value(saved).unwrap();
            let report = culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap();
            let reader = SqlDisclosure::at_publication(owner, &Everything).advice_presentation();
            let output = culprit_model::present_json_string(&report, reader).unwrap();
            assert!(output.contains(VALUE) && output.contains(SHOWN_CLIENT), "{}", engine.as_str());
            assert_eq!(window(&output, PASSWORD), None, "{}", engine.as_str());
        }
    }

    /// No password stays in these texts. Most take only the words of a fixed list or a count. The ID of a session goes into
    /// a statement that ends it, so it takes only digits. `program` loses a password when the record is read.
    const FIXED: &[&str] = &[
        "activity",
        "capabilities",
        "capability",
        "code_ownership",
        "condition",
        "conflict_retries",
        "data",
        "disk_tables",
        "engine",
        "environment",
        "holder",
        "nature",
        "population",
        "program",
        "protects",
        "qualified_horizons",
        "read_restarts",
        "reason",
        "retries",
        "role",
        "session",
        "temporary_table",
        "transactions_behind",
        "warnings",
        "written_blocks",
    ];

    /// Every text that a client can write holds a password, so a field that is shown without `hide_secrets` fails
    /// here. So does a new text that takes none, until somebody says which list it belongs to.
    #[test]
    fn no_text_of_a_scan_shows_a_password() {
        let roster = crate::fixture_admission::fixture_roster();
        let mut found = std::collections::BTreeSet::new();
        for engine in engines() {
            let label = engine.as_str();
            let mut snapshot = marked_snapshot(&engine);
            plant_clients(&engine, &mut snapshot);
            add_whole_reads(&engine, &mut snapshot);
            let whole = serde_json::to_value(&snapshot).unwrap();
            let (snapshot, planted) = with_passwords(&snapshot);
            let kind = |field: &String| field.trim_end_matches("[]").rsplit('.').next().unwrap().to_owned();
            let took: std::collections::BTreeSet<_> = planted.iter().map(kind).collect();
            let missed = filled(&whole).into_iter().filter(|field| {
                is_written(field) && !took.contains(&kind(field)) && !FIXED.contains(&kind(field).as_str())
            });
            found.extend(missed.map(|field| format!("{label}: {field} took no password")));

            let report =
                culprit_core::analysis::analyze_admitted(snapshot, &[], roster, roster.require(&engine).unwrap());
            let report = report.unwrap();
            let admitted = culprit_core::ResolvedReport::resolve(&report, roster).unwrap();
            let shared = serde_json::to_value(disclosure::report(&admitted).unwrap()).unwrap();
            let leaks = fields_with(PASSWORD, &shared);
            found.extend(leaks.into_iter().map(|field| format!("{label}: report{field}")));
            assert!(shared.to_string().contains("Pwd=…"), "{label}: no text with a hidden password arrived");
            for (surface, document) in [
                ("Markdown", report_markdown_in(&admitted, &ExportOptions::default())),
                ("HTML", report_html_in(&admitted, &ExportOptions::default())),
            ] {
                if window(&document.unwrap(), PASSWORD).is_some() {
                    found.insert(format!("{label}: {surface}"));
                }
            }
        }
        assert!(found.is_empty(), "{} fields:\n{}", found.len(), found.into_iter().collect::<Vec<_>>().join("\n"));
    }

    /// What a client, a statement or the engine writes into a record. The other texts are names in the database.
    const WRITTEN: [&str; 6] = ["application", "host", "text", "message", "reason", "error"];

    /// The collector sends a record on as this step leaves it.
    #[test]
    fn no_record_for_the_archive_holds_a_password_that_a_client_wrote() {
        use culprit_core::telemetry::{ExportedRecord, fixture::recorded::read_originals};
        type Capture = (CollectionDescription, Vec<TelemetryRecord>);
        let roster = crate::fixture_admission::fixture_roster();
        let recorded =
            read_originals().into_values().filter_map(|capture| serde_json::from_str::<Capture>(capture.get()).ok());
        let capture = CaptureIdentity {
            observation_id: "a".repeat(32),
            revision: Some(CaptureRevision {
                outbox_id: "test-outbox".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        };
        let (mut planted, mut leaks) = (BTreeMap::<(String, &str), usize>::new(), std::collections::BTreeSet::new());
        for (source, rows) in recorded
            .chain(crate::capture_fixtures::current_request_work::current_request_work_evidence_cases())
            .chain([crate::capture_fixtures::clickhouse::clickhouse_failure_with_family()])
        {
            let engine = roster.require(&source.target.engine()).unwrap();
            let kind = |field: &str| WRITTEN.into_iter().find(|kind| field.ends_with(&format!(".{kind}")));
            let exported = |row: &serde_json::Value| {
                let row = serde_json::from_value(row.clone()).ok()?;
                let record = ExportedRecord::new_in(&source, &capture, row, engine).ok()?;
                Some(serde_json::to_value(record.record).unwrap())
            };
            for row in rows {
                let mut row = serde_json::to_value(row).unwrap();
                plant_passwords(&mut row, |row| exported(row).is_some());
                let Some(archived) = exported(&row) else { continue };
                for kind in fields_with(PASSWORD, &row).iter().filter_map(|field| kind(field)) {
                    *planted.entry((engine.id().as_str().to_owned(), kind)).or_default() += 1;
                }
                let left = fields_with(PASSWORD, &archived);
                leaks.extend(
                    left.into_iter()
                        .filter(|field| kind(field).is_some())
                        .map(|field| format!("{}{field}", source.source)),
                );
            }
        }
        assert!(leaks.is_empty(), "{leaks:#?}");
        for engine in [engine_ids::MSSQL, engine_ids::POSTGRES, engine_ids::MYSQL, engine_ids::CLICKHOUSE] {
            assert!(
                planted.contains_key(&(engine.as_str().to_owned(), "text")),
                "{}: no statement took a password",
                engine.as_str()
            );
        }
        for engine in [engine_ids::MSSQL, engine_ids::POSTGRES] {
            assert!(
                planted.contains_key(&(engine.as_str().to_owned(), "application")),
                "{}: no client took a password",
                engine.as_str()
            );
        }
    }

    /// Scans of real servers. They hold what the planted ones don't: plans, and statements that a library writes.
    const DEMOS: [&str; 6] = [
        "mssql-demo.report.json",
        "pg-demo.report.json",
        "mysql-demo.report.json",
        "sqlite-demo.report.json",
        "yugabyte-demo.report.json",
        "clickhouse-demo.json",
    ];

    fn demo_scan(file: &str) -> SnapshotDraft {
        let path = format!("{}/../../fixtures/{file}", env!("CARGO_MANIFEST_DIR"));
        let mut saved: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        if saved["snapshot"].is_object() {
            saved = saved["snapshot"].take();
        }
        serde_json::from_value(saved).unwrap()
    }

    #[test]
    fn a_shared_report_hides_the_values_and_shows_the_names() {
        let roster = crate::fixture_admission::fixture_roster();
        let mut comparison = Comparison::new(&LISTED);
        let mut found = Vec::new();
        for engine in engines() {
            let owner = roster.require(&engine).unwrap();
            let mut snapshot = marked_snapshot(&engine);
            plant_clients(&engine, &mut snapshot);
            add_whole_reads(&engine, &mut snapshot);
            let report = culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap();
            let admitted = culprit_core::ResolvedReport::resolve(&report, roster).unwrap();
            let shared = disclosure::report(&admitted).unwrap();
            let json = |report: &culprit_core::Report| serde_json::to_value(report).unwrap();
            let shared_json = json(&shared);
            let text = shared_json.to_string();
            if let Some(leak) = violation(&text) {
                found.push(format!("{}: {leak}", engine.as_str()));
            }
            // Two engines record the login of a session in a scan.
            let login = [engine_ids::MSSQL, engine_ids::POSTGRES].contains(&engine).then_some(LOGIN);
            let names = [DATABASE, SERVER, HOST, TENANT, SOURCE, SHOWN_CLIENT, SESSION].into_iter().chain(login);
            let hidden = hidden_names(&text, &names.collect::<Vec<_>>());
            found.extend(hidden.iter().map(|name| format!("{}: hid {name}", engine.as_str())));
            let changed = comparison.differences(&json(&report), &json(&report), &shared_json);
            found.extend(changed.into_iter().map(|line| format!("{}: {line}", engine.as_str())));

            let saved: culprit_core::Report = serde_json::from_value(json(&report)).unwrap();
            let opened = culprit_core::ResolvedReport::resolve(&saved, roster).unwrap();
            let again = json(&disclosure::report(&opened).unwrap());
            let changed = Comparison::new(&LISTED).differences(&shared_json, &shared_json, &again);
            found.extend(changed.into_iter().map(|line| format!("{}, saved: {line}", engine.as_str())));
        }
        for file in DEMOS {
            let snapshot = demo_scan(file);
            let owner = roster.require(&snapshot.server.engine).unwrap();
            let report = culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap();
            let shared = disclosure::report(&culprit_core::ResolvedReport::resolve(&report, roster).unwrap()).unwrap();
            let [report, shared] = [&report, &shared].map(|report| serde_json::to_value(report).unwrap());
            found.extend(
                comparison.differences(&report, &report, &shared).into_iter().map(|line| format!("{file}: {line}")),
            );
        }
        found.extend(comparison.unused().into_iter().map(|path| format!("nothing changed at {path}")));
        assert!(found.is_empty(), "{} differences:\n{}", found.len(), found.join("\n"));
    }

    #[test]
    fn a_shared_dashboard_hides_the_values_and_shows_the_names() {
        let roster = crate::fixture_admission::fixture_roster();
        let mut found = Vec::new();
        let mut compare = |name: &str, snapshot: SnapshotDraft| {
            let owner = roster.require(&snapshot.server.engine).unwrap();
            let report = culprit_core::analysis::analyze_admitted(snapshot, &[], roster, owner).unwrap();
            let [whole, shared] = dashboards(&culprit_core::ResolvedReport::resolve(&report, roster).unwrap());
            found.extend(violation(&shared.to_string()).map(|leak| format!("{name}: {leak}")));
            let changed = Comparison::new(&LISTED).differences(&whole, &whole, &shared);
            // An engine's own error can quote a value.
            let is_error = |line: &String| line.contains(" fails ") && line.contains("([redacted])");
            found.extend(changed.into_iter().filter(|line| !is_error(line)).map(|line| format!("{name}: {line}")));
        };
        for engine in engines() {
            compare(engine.as_str(), marked_snapshot(&engine));
        }
        for file in DEMOS {
            compare(file, demo_scan(file));
        }
        assert!(found.is_empty(), "{} differences:\n{}", found.len(), found.join("\n"));
    }

    /// Without the sentence that says what is missing, a shared record reads as if all were well.
    #[test]
    fn a_shared_record_says_what_the_scan_could_not_read() {
        use culprit_core::analysis::{DigestView, digest_in, drift_in, index_advice_in};
        fn json(record: &impl serde::Serialize) -> serde_json::Value {
            serde_json::to_value(record).unwrap()
        }
        let roster = crate::fixture_admission::fixture_roster();
        let mut found = Vec::new();
        for file in DEMOS {
            let seen = demo_scan(file);
            let mut blind = seen.clone();
            (blind.workload, blind.deadlocks) = (None, None);
            blind.indexes.clear();
            blind.columns.clear();
            blind.foreign_keys.clear();
            blind.constraints.clear();
            blind.settings.clear();
            for source in &mut blind.sources {
                source.state = SourceState::Unavailable;
            }
            let owner = roster.require(&seen.server.engine).unwrap();
            let [seen, blind] =
                [seen, blind].map(|scan| culprit_core::analysis::analyze_admitted(scan, &[], roster, owner).unwrap());
            let admitted = culprit_core::ResolvedReport::resolve(&blind, roster).unwrap();
            let policy = SqlDisclosure::redacted(owner);
            let advice = index_advice_in(&admitted);
            let mut shared_advice = advice.clone();
            index_advice(&mut shared_advice, policy, roster).unwrap();
            let access = culprit_model::EngineAccess::admitted(owner);
            let drift = drift_in(&seen, &blind, access, access);
            let mut shared_drift = drift.clone();
            disclosure::drift(&mut shared_drift, policy, policy, roster).unwrap();
            assert!(advice.definitions_unread(), "{file}: the index advice has to miss something");
            assert!(!drift.b.unread.is_empty(), "{file}: the comparison has to miss something");
            let why = culprit_model::message!("provider.mssql.progress.changed_request");
            let engine = blind.snapshot.server.engine.clone();
            let mut progress = QueryProgress::unobserved("51", engine, "2026-01-01T00:00:00Z".into());
            progress.note = Some(why.clone().into());
            let mut shared_progress = progress.clone();
            query_progress(&mut shared_progress, policy, roster).unwrap();
            let mut live: LiveState = serde_json::from_value(serde_json::json!({
                "notes": [], "taken_at": "2026-01-01T00:00:00Z", "sessions": [], "waits": [], "session_actions": []
            }))
            .unwrap();
            live.notes.push(why.into());
            let mut shared_live = live.clone();
            disclosure::live(&mut shared_live, policy);
            let digest = digest_in(&admitted, None, 5, 5).unwrap();
            let shared_digest = DigestView::for_publication(&admitted).unwrap().digest(None, 5, 5).unwrap();
            let [board, shared_board] = dashboards(&admitted);
            for (record, whole, shared) in [
                ("report", json(&blind), json(&disclosure::report(&admitted).unwrap())),
                ("index advice", json(&advice), json(&shared_advice)),
                ("drift", json(&drift), json(&shared_drift)),
                ("digest", json(&digest), json(&shared_digest)),
                ("dashboard", board, shared_board),
                ("progress", json(&progress), json(&shared_progress)),
                ("live", json(&live), json(&shared_live)),
            ] {
                let lost = Comparison::new(&LISTED).differences(&whole, &whole, &shared);
                found.extend(lost.into_iter().map(|line| format!("{file}, {record}: {line}")));
            }
        }
        assert!(found.is_empty(), "{} differences:\n{}", found.len(), found.join("\n"));
    }

    #[test]
    fn refusing_a_mismatched_engine_carries_no_private_input() {
        let mut mismatched = marked_snapshot(&engine_ids::POSTGRES);
        mismatched.identity = Some(DatabaseIdentity::server(engine_ids::MYSQL, DATABASE, HOST, 1, None));
        let roster = crate::fixture_admission::fixture_roster();
        match culprit_core::ResolvedSnapshot::resolve(&mismatched, roster) {
            Err(error) => assert_private("snapshot-wire", "postgres", &format!("{error:?}")),
            Ok(_) => panic!("a mismatched engine was accepted"),
        }
    }

    fn story_json(sql: &str, engine: &EngineId) -> String {
        let owner = crate::fixture_admission::fixture_engine(engine);
        let mut deadlock = opposite(sql, "SELECT 1");
        // Construct the story before disclosure as a provider does. Its stored message arguments and its display
        // text are both part of the output, including the 59-character preview of each participant's statement.
        culprit_model::deadlock::classify_in(owner.spec(), &mut deadlock);
        culprit_model::deadlock::redact_in(&mut deadlock, owner.spec());
        let first = serde_json::to_string(&deadlock).unwrap();
        culprit_model::deadlock::redact_in(&mut deadlock, owner.spec());
        assert_eq!(serde_json::to_string(&deadlock).unwrap(), first);
        first
    }

    #[test]
    fn replay_each_deadlock_corpus_case_in_the_serialized_story() {
        for engine in engines() {
            for (name, sql) in corpus_sql() {
                let story = story_json(&sql, &engine);
                assert_private(name, engine.as_str(), &story);
                assert_eq!(story.contains(NAMED_DB), sql.contains(NAMED_DB), "{} | {story}", engine.as_str());
            }
        }
    }

    fn straddling(clip: usize, offset: usize) -> String {
        let prefix = "SELECT id FROM orders WHERE token = 'é";
        let fill = clip - offset - prefix.chars().count();
        let sql = format!("{prefix}{}{VALUE}'", "a".repeat(fill));
        let (before, _) = sql.split_once(VALUE).unwrap();
        assert_eq!(before.chars().count() + offset, clip);
        sql
    }

    #[test]
    fn a_value_marker_that_straddles_a_clip_never_survives() {
        use culprit_model::plan::DefinitionPayload;
        use culprit_workspace::presentation::statement;

        for engine in engines() {
            let owner = crate::fixture_admission::fixture_engine(&engine);
            let grammar = owner.grammar();
            for &clip in CLIP_LENGTHS {
                for offset in 1..VALUE.len() {
                    let sql = straddling(clip, offset);
                    let redacted = redact_sql_for_grammar(&sql, grammar);
                    assert_eq!(violation(&redacted), None, "{} clip {clip} offset {offset}", engine.as_str());
                    assert_eq!(redact_sql_for_grammar(&redacted, grammar), redacted);
                    let clipped = culprit_model::format::text_excerpt(&redacted, clip);
                    assert_eq!(violation(&clipped), None);
                    let preview = statement::bounded_template(&redacted, SqlDisclosure::redacted(owner), clip);
                    assert_eq!(violation(&preview), None);
                    let payload = DefinitionPayload::sql_with_grammar(&sql, grammar);
                    assert_eq!(violation(&statement::sql(Some(&payload))), None);
                    let json = statement::public_json_with(&payload, SqlDisclosure::redacted(owner));
                    assert_eq!(violation(&json.to_string()), None);
                    assert_eq!(violation(&story_json(&sql, &engine)), None);
                    #[cfg(feature = "notify")]
                    assert_eq!(violation(&alert_json(&engine, &sql, crate::fixture_admission::fixture_roster())), None);
                }
            }
        }
    }

    #[test]
    fn statement_previews_never_publish_the_prefix_of_a_kept_name() {
        use culprit_model::plan::DefinitionPayload;
        use culprit_workspace::presentation::statement;

        for engine in engines() {
            let owner = crate::fixture_admission::fixture_engine(&engine);
            let policy = SqlDisclosure::redacted(owner);
            for (limit, label) in [(100, "human"), (512, "json")] {
                for offset in 1..TABLE.len() {
                    let prefix = "SELECT ";
                    let whitespace = " ".repeat(limit - offset - prefix.len());
                    let sql = format!("{prefix}{whitespace}{TABLE} FROM orders");
                    assert_eq!(sql.find(TABLE), Some(limit - offset));
                    let payload = DefinitionPayload::sql_with_grammar(&sql, owner.grammar());
                    let output = if label == "human" {
                        statement::sql(Some(&payload))
                    } else {
                        statement::public_json_with(&payload, policy).to_string()
                    };
                    assert_eq!(violation(&output), None, "{} {label} offset {offset}", engine.as_str());
                }
            }
        }
    }

    #[test]
    fn the_probe_detects_joined_names_partial_names_and_overlapping_private_windows() {
        assert_eq!(violation(&format!("{SCHEMA}.{TABLE}.{COLUMN}")), None);
        assert!(violation(&format!("x{TABLE}")).is_some());
        assert!(violation(&format!("{TABLE} and {}", &TABLE[2..8])).is_some());
        assert!(violation(&VALUE[3..9].to_ascii_lowercase()).is_some());
        assert!(window("secret", "secret_tag").is_some());
    }

    // Use the scanner and the current grammar's identifier admission, never an independent list of quote modes.
    fn valid_name_tokens(sql: &str, grammar: &culprit_model::dialect::GrammarProfile) -> bool {
        use culprit_model::sql::scanner::{RawSpan, ScanOptions, scan_spanned};
        let names = [COLUMN, TABLE, SCHEMA];
        let mut valid = true;
        scan_spanned(sql, ScanOptions::for_editor(grammar), |start, end, span| {
            let token = &sql[start..end];
            if names.iter().any(|name| token.contains(name)) {
                valid = match span {
                    RawSpan::Word(raw) => names.contains(&raw) && grammar.is_regular_identifier(raw),
                    RawSpan::QuotedIdentifier { raw, closed: true, .. } => {
                        grammar.is_valid_quoted_identifier_token(raw)
                    }
                    _ => false,
                };
            }
            valid
        });
        valid
    }

    // Exercise each syntax independently. An earlier unclosed or unsupported token in the
    // mixed statement must not conceal a bug later in the same statement.
    fn marked_expressions(grammar: &culprit_model::dialect::GrammarProfile) -> Vec<String> {
        use culprit_model::dialect::{DollarQuote, HashLineComment};
        let mut expressions = vec![
            format!("'{VALUE}'"),
            format!("N'{VALUE}'"),
            format!("E'{VALUE}'"),
            format!("'é{VALUE}'"),
            format!("0x{HEX}"),
            format!("X'{HEX}'"),
            format!("'{VALUE}"),
            format!("1 /* {VALUE} */"),
            format!("1 -- {VALUE}\n"),
            format!("1 /*+ {VALUE} */"),
        ];
        if !matches!(grammar.dollar_quote, DollarQuote::Disabled) {
            expressions.push(format!("${TAG}${VALUE}${TAG}$"));
            expressions.push(format!("$${VALUE}$$"));
        }
        if !matches!(grammar.hash_line_comment, HashLineComment::Disabled) {
            expressions.push(format!("1 # {VALUE}\n"));
        }
        if grammar.unicode_quotes.is_some() {
            expressions.push(format!("U&'{VALUE}'"));
        }
        expressions
    }

    #[test]
    fn each_literal_and_comment_is_checked_before_another_can_hide_it() {
        for engine in engines() {
            let owner = crate::fixture_admission::fixture_engine(&engine);
            let grammar = owner.grammar();
            for expression in marked_expressions(grammar) {
                let sql = format!("SELECT {COLUMN} FROM {TABLE} WHERE {COLUMN} = {expression}");
                assert!(violation(&sql).is_some());
                let safe = redact_sql_for_grammar(&sql, grammar);
                assert_eq!(violation(&safe), None, "{} {expression}", engine.as_str());
                assert!(valid_name_tokens(&safe, grammar));
                assert_eq!(redact_sql_for_grammar(&safe, grammar), safe);
            }
        }
    }

    fn leak_config() -> ProptestConfig {
        use proptest::test_runner::FileFailurePersistence;
        let mut options = config(16);
        options.failure_persistence = Some(Box::new(FileFailurePersistence::Direct("proptest-regressions/leak.txt")));
        options
    }

    proptest! {
        #![proptest_config(leak_config())]

        #[test]
        fn generated_statements_reach_all_public_projections(
            engine in prop::sample::select(engines().to_vec()),
            offset in 0..2048usize,
            syntax in 0..16usize,
        ) {
            let owner = crate::fixture_admission::fixture_engine(&engine);
            let expressions = marked_expressions(owner.grammar());
            let expression = &expressions[syntax % expressions.len()];
            let sql = format!("SELECT {COLUMN} FROM {TABLE} WHERE {COLUMN} = {}{expression}", " ".repeat(offset));
            let mut hits = Hits::default();
            publish_all(&mut hits, &engine, &sql);
            hits.finish(1);
        }

        #[test]
        fn hostile_identifiers_do_not_split_a_kept_name_or_leak_a_value(
            engine in prop::sample::select(engines().to_vec()),
            offset in 0..400usize,
            piece in prop_oneof![
                Just("\"".to_string()),
                Just("'".to_string()),
                Just("]".to_string()),
                Just("`".to_string()),
                Just("\n".to_string()),
                Just("<img>".to_string()),
                Just("](http://x)".to_string()),
                Just("*_".to_string()),
            ],
        ) {
            let owner = crate::fixture_admission::fixture_engine(&engine);
            let grammar = owner.grammar();
            let table = format!("{TABLE}{piece}");
            let quoted = grammar.quote_strict(&table).expect("nonempty fixture name");
            for token in [table, quoted] {
                let sql = format!(
                    "SELECT {COLUMN} FROM {SCHEMA}.{token} WHERE {COLUMN} = '{}{VALUE}'",
                    "b".repeat(offset)
                );
                let redacted = redact_sql_for_grammar(&sql, grammar);
                prop_assert_eq!(violation(&redacted), None, "{}", redacted);
                prop_assert!(valid_name_tokens(&redacted, grammar), "{redacted}");
                prop_assert_eq!(redact_sql_for_grammar(&redacted, grammar), redacted);
                let story = story_json(&sql, &engine);
                prop_assert_eq!(violation(&story), None, "{}", story);
            }
        }
    }
}
