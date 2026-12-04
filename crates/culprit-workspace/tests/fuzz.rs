//! Property tests over the parsers that read what people paste or point Culprit at: query plans in every format, SQL
//! (redaction, fingerprints, the read-only check, the DDL linter), connection strings and framework query logs.
//! Each property runs on every test run with a fixed case count; for a deeper search, raise it:
//! `PROPTEST_CASES=20000 cargo test --locked -p culprit-workspace --test all fuzz::`.
//! A failing case is shrunk to a minimal input and saved under proptest-regressions/ to be replayed first.

use culprit_core::engine_ids;
use std::path::Path;

use culprit_core::EngineId;
use proptest::prelude::*;

fn parse_fixture_connection(
    input: &str,
    engine: Option<EngineId>,
    via_ssh: bool,
) -> culprit_core::Result<culprit_workspace::ParsedConnection> {
    let home = tempfile::tempdir().unwrap();
    let workspace = culprit_workspace::Workspace::open_in(
        home.path(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    );
    workspace.parse_connection_in(input, engine, via_ssh)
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
fn plan_corpus() -> Vec<String> {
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
            let back: culprit_core::Plan = serde_json::from_str(&json).expect("a saved plan reads back");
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
    use culprit_core::MAX_PLAN_DEPTH;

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
                let too_deep = culprit_core::plan::too_deep();
                if format == "mysql-tree" {
                    // The live provider calls the tree reader directly, before the importer's final depth check.
                    let result = culprit_mysql_portable::plan::parse_tree(&over_limit, None, None).map(|p| p.depth());
                    assert_eq!(result.unwrap_err().message, too_deep.message);
                }
                let error = crate::fixture_admission::parse_plan_fixture(&over_limit).unwrap_err();
                assert_eq!(error.code, too_deep.code);
                assert_eq!(
                    error.message,
                    culprit_core::t!(
                        "engine.plans.unreadable",
                        format = culprit_core::i18n::t(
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
        let redacted = culprit_core::redact::redact_sql_for_grammar(&sql, crate::fixture_admission::fixture_engine(&engine).grammar());
        prop_assert!(!redacted.contains(&secret), "{engine:?}: {redacted}");
        prop_assert!(!redacted.contains(&number.to_string()), "{engine:?}: {redacted}");
        prop_assert_eq!(culprit_core::redact::redact_sql_for_grammar(&redacted, crate::fixture_admission::fixture_engine(&engine).grammar()), redacted.clone(), "redacting twice changes nothing");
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
        let one = culprit_core::fingerprint::fingerprint_for_grammar(&format!("{before} WHERE s = '{a}' AND n = {x}"), crate::fixture_admission::fixture_engine(&engine).grammar());
        let two = culprit_core::fingerprint::fingerprint_for_grammar(&format!("{before} WHERE s = '{b}' AND n = {y}"), crate::fixture_admission::fixture_engine(&engine).grammar());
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
        prop_assert!(!culprit_core::sql::reads_only_for_grammar(&sql, crate::fixture_admission::fixture_engine(&engine)), "{engine:?} took a write for a read: {sql}");
    }

    /// Arbitrary text through the statement checks and the DDL linter: an answer, never a crash.
    #[test]
    fn arbitrary_sql_is_checked_not_a_crash(text in "\\PC{0,300}", engine in prop::sample::select(ENGINES.to_vec())) {
        let _ = culprit_core::sql::check_for_grammar(&text, crate::fixture_admission::fixture_engine(&engine));
        let _ = culprit_core::sql::reads_only_for_grammar(&text, crate::fixture_admission::fixture_engine(&engine));
        let _ = culprit_core::redact::redact_sql_for_grammar(&text, crate::fixture_admission::fixture_engine(&engine).grammar());
        let _ = culprit_core::fingerprint::fingerprint_for_grammar(&text, crate::fixture_admission::fixture_engine(&engine).grammar());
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
        let input = match style {
            0 => format!("postgres://{user}:{uri_password}@{host}:5432/shop"),
            1 => format!("mysql://{user}:{uri_password}@{host}/shop"),
            2 => format!("Server=tcp:{host},1433;Database=shop;User ID={user};Password=\"{ado_password}\";Encrypt=True"),
            _ => format!("host={host} port=5432 dbname=shop user={user} password='{libpq_password}'"),
        };
        let parsed = parse_fixture_connection(&input, picked, false)
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        let shown = serde_json::to_value(&parsed).unwrap();
        prop_assert!(!contains_secret(&shown, &password), "the password came back: {shown}");
        prop_assert!(parsed.has_password, "{input}");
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
        if let Some(mut reader) = culprit_querylog::Reader::detect_with_grammar(text.lines(), engine.grammar()) {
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
        assert!(serde_json::from_str::<culprit_core::Plan>(&json).is_ok(), "{text}");
    }
}
