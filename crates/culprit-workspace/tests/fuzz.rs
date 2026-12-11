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

/// Generated leak check (`leak-harness.md`). One run plants unique markers on each engine's demo snapshot and reads
/// every output this crate can produce without a new dependency: the shared snapshot wire, the disclosure projections
/// MCP and the CLI serialize, report Markdown and HTML, verification Markdown, and (with the `notify` feature) the
/// sanitized alert event. The collector outbox stores that same redacted snapshot.
mod leak {
    use super::config;
    use culprit_core::engine_ids;
    use culprit_core::export::ExportOptions;
    use culprit_core::{
        ChangeEvent, ChangeStatus, DatabaseIdentity, Deadlock, DeadlockProcess, DeadlockReport, DeadlockResource,
        EngineId, EventAction, EventKind, EventLink, EventSource, LocalizedText, MeasurementScope, QueryChange,
        QueryProgress, SnapshotDraft, TimelineSource,
    };
    use culprit_model::disclosure::SqlDisclosure;
    use culprit_workspace::export::{report_html_in, report_markdown_in, verification_markdown};
    use culprit_workspace::presentation::disclosure::{self, index_advice, query_progress};
    use culprit_workspace::presentation::mask::IdentityMasker;
    use proptest::prelude::*;

    const VALUE: &str = "ZzqVal9mX4qR";
    const HEX: &str = "F00DCAFEBABE1234";
    const DATABASE: &str = "QqDbName7kLp2";
    const LEAD: &str = "QqLeadQual8n";
    const SERVER: &str = "QqSrvQual3mT";
    const LOGIN: &str = "QqLogin4nBx8";
    const TENANT: &str = "QqTenant5cVy";
    const HOST: &str = "qqhost6dwz2.zzq";
    const COLUMN: &str = "zzqcolaa91qw";
    const TABLE: &str = "zzqtblbb82er";
    const SCHEMA: &str = "zzqschcc73ty";
    const UUID: &str = "deadbeef-1234-5678-9abc-def012345678";
    const TAG: &str = "secret_tag";
    const CANARY_DB: &str = "canary_secret_db";

    /// Clip lengths that cut a statement on an output path. A marker is planted so it straddles each one.
    const CLIP_LENGTHS: [usize; 14] = [59, 89, 99, 100, 140, 159, 160, 200, 240, 300, 512, 1024, 2048, 4000];

    fn engines() -> [EngineId; 6] {
        [
            engine_ids::MSSQL,
            engine_ids::POSTGRES,
            engine_ids::YUGABYTE,
            engine_ids::MYSQL,
            engine_ids::SQLITE,
            engine_ids::CLICKHOUSE,
        ]
    }

    fn demo(engine: &EngineId) -> &'static str {
        if engine == &engine_ids::MSSQL {
            include_str!("../../../fixtures/mssql-demo.json")
        } else if engine == &engine_ids::POSTGRES {
            include_str!("../../../fixtures/postgres-demo.json")
        } else if engine == &engine_ids::YUGABYTE {
            include_str!("../../../fixtures/yugabyte-demo.json")
        } else if engine == &engine_ids::MYSQL {
            include_str!("../../../fixtures/mysql-demo.json")
        } else if engine == &engine_ids::SQLITE {
            include_str!("../../../fixtures/sqlite-demo.json")
        } else if engine == &engine_ids::CLICKHOUSE {
            include_str!("../../../fixtures/clickhouse-demo.json")
        } else {
            panic!("no demo snapshot for {}", engine.as_str());
        }
    }

    fn windows(marker: &str) -> Vec<String> {
        let chars: Vec<char> = marker.chars().collect();
        if chars.len() < 6 {
            return vec![marker.to_string()];
        }
        chars.windows(6).map(|window| window.iter().collect()).collect()
    }

    fn ident(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '_'
    }

    /// Value markers whose 6-character windows can overlap. A hit is the whole token, or a
    /// window that no other marker contains, so `secret` inside `canary_secret_db` is not
    /// also charged to `secret_tag`.
    fn value_markers() -> [&'static str; 13] {
        [
            VALUE,
            HEX,
            DATABASE,
            LEAD,
            SERVER,
            LOGIN,
            TENANT,
            HOST,
            CANARY_DB,
            UUID,
            TAG,
            "zzq<img9m",
            "zzq](http://evil9m",
        ]
    }

    fn excerpt(output: &str, needle: &str) -> String {
        let Some(at) = output.find(needle) else {
            return String::new();
        };
        let start = output[..at].char_indices().rev().nth(48).map(|(index, _)| index).unwrap_or(0);
        let end = output[at + needle.len()..]
            .char_indices()
            .nth(48)
            .map(|(index, _)| at + needle.len() + index)
            .unwrap_or(output.len());
        let mut text = output[start..end].replace(['\n', '\r'], " ");
        if start > 0 {
            text.insert(0, '…');
        }
        if end < output.len() {
            text.push('…');
        }
        text
    }

    /// Name markers may survive only as a whole bare identifier or a strict quote of one.
    /// Returns the surviving fragment when the name was cut.
    fn name_cut(output: &str, name: &str) -> Option<String> {
        let mut rest = output.to_string();
        for form in [
            format!("\\{name}"),
            name.replace('_', "\\_"),
            format!("\"{name}\""),
            format!("[{name}]"),
            format!("`{name}`"),
        ] {
            rest = rest.replace(&form, " ");
        }
        let chars: Vec<char> = rest.chars().collect();
        let name_chars: Vec<char> = name.chars().collect();
        let mut bare = String::new();
        let mut i = 0;
        while i < chars.len() {
            if chars[i..].starts_with(&name_chars) {
                let before = i == 0 || !ident(chars[i - 1]);
                let after = i + name_chars.len();
                let after_ok = after >= chars.len() || !ident(chars[after]);
                if before && after_ok {
                    bare.push(' ');
                    i = after;
                    continue;
                }
            }
            bare.push(chars[i]);
            i += 1;
        }
        windows(name).into_iter().find(|window| bare.contains(window))
    }

    fn value_hit(output: &str, marker: &str) -> Option<String> {
        if output.contains(marker) {
            return Some(marker.to_string());
        }
        windows(marker).into_iter().find(|window| {
            output.contains(window) && !value_markers().iter().any(|other| *other != marker && other.contains(window))
        })
    }

    fn planted_sql() -> String {
        format!(
            "SELECT {COLUMN} FROM {SERVER}.{LEAD}.{SCHEMA}.{TABLE} WHERE {COLUMN} = '{VALUE}' \
             AND n = N'{VALUE}' AND e = E'{VALUE}' AND d = ${TAG}${VALUE}${TAG}$ \
             AND h = 0x{HEX} /* {VALUE} */ -- {VALUE}\n# {VALUE}\nAND u = 'é{VALUE}' AND open = '{VALUE}"
        )
    }

    fn markup_probe() -> String {
        format!("note zzq<img9m and zzq](http://evil9m {VALUE}")
    }

    fn opposite(statement: &str, other: &str) -> Deadlock {
        let process = |id: &str, session: &str, sql: &str| DeadlockProcess {
            id: id.into(),
            session: Some(session.into()),
            statement: Some(sql.into()),
            login: Some(LOGIN.into()),
            host: Some(HOST.into()),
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
                "canary_secret_db",
                format!("SELECT a, b, c, d, e, f, g, h, i, j, k FROM {CANARY_DB}.public.orders WHERE x = 1"),
            ),
            ("deadbeef", uuid_at),
            ("secret_tag", tag_at),
        ]
    }

    struct Hits {
        rows: Vec<String>,
        accepted: u32,
        refused: u32,
    }

    impl Hits {
        fn leak(&mut self, surface: &str, engine: &str, field: &str, output: &str) {
            for marker in value_markers() {
                if let Some(window) = value_hit(output, marker) {
                    let near = excerpt(output, &window);
                    self.rows.push(format!("{surface} | {engine} | {field} | {marker} via {window} :: {near}"));
                }
            }
            for name in [COLUMN, TABLE, SCHEMA] {
                if let Some(window) = name_cut(output, name) {
                    let near = excerpt(output, &window);
                    self.rows.push(format!("{surface} | {engine} | {field} | {name} cut via {window} :: {near}"));
                }
            }
        }

        fn output(&mut self, surface: &str, engine: &str, field: &str, output: &str) {
            self.leak(surface, engine, field, output);
            if surface.ends_with("json") {
                if serde_json::from_str::<serde_json::Value>(output).is_err() {
                    self.rows.push(format!("{surface} | {engine} | {field} | json does not parse"));
                }
            }
        }

        fn refusal(&mut self, surface: &str, engine: &str, shown: &str) {
            self.refused += 1;
            self.leak(surface, engine, "refusal", shown);
        }
    }

    fn plant(engine: &EngineId) -> SnapshotDraft {
        let mut snapshot: SnapshotDraft = serde_json::from_str(demo(engine)).expect("demo snapshot");
        let sql = planted_sql();
        snapshot.server.database = DATABASE.into();
        snapshot.bind_identity(DatabaseIdentity::server(engine.clone(), DATABASE, HOST, 1, Some(TENANT.into())));
        if let Some(workload) = snapshot.workload.as_mut()
            && let Some(query) = workload.queries.first_mut()
        {
            query.text = sql.clone();
        }
        if let Some(family) = snapshot.query_families.first_mut() {
            family.sample = sql.clone();
        }
        snapshot.notes.push(culprit_core::CollectorNote {
            collector: "leak-harness".into(),
            message: LocalizedText::raw(markup_probe()),
            table: Some(format!("{SCHEMA}.{TABLE}")),
        });
        let mut deadlocks = vec![opposite(&sql, &format!("UPDATE {TABLE} SET {COLUMN} = '{VALUE}'"))];
        for (_, statement) in corpus_sql() {
            deadlocks.push(opposite(&statement, "SELECT 1"));
        }
        snapshot.deadlocks = Some(DeadlockReport {
            scope: Some(MeasurementScope::Database),
            deadlocks,
            source: "leak-harness".into(),
            since_hours: 1.0,
            ..Default::default()
        });
        snapshot
    }

    fn disclosure_outputs(engine: &EngineId, sql: &str, roster: &culprit_core::Roster) -> Vec<(&'static str, String)> {
        let grammar = crate::fixture_admission::fixture_engine(engine).grammar();
        let policy = SqlDisclosure::redacted(grammar);
        let masker = IdentityMasker::unstamped();
        let mut out = Vec::new();

        let mut progress = QueryProgress::unobserved(LOGIN, engine.clone(), "2026-01-01T00:00:00Z".into());
        progress.statement = Some(sql.into());
        progress.note = Some(format!("progress {VALUE}"));
        if let Err(error) = query_progress(&mut progress, policy, &masker, roster) {
            out.push(("query-progress", format!("refusal {}", error.message)));
        } else {
            out.push(("query-progress", serde_json::to_string(&progress).unwrap()));
        }

        let mut changes = culprit_core::Changes {
            connection: "shop".into(),
            engine: engine.clone(),
            source: TimelineSource::Scans,
            population: None,
            baseline: culprit_core::Period { start: "2026-01-01T00:00:00Z".into(), end: "2026-01-02T00:00:00Z".into() },
            recent: culprit_core::Period { start: "2026-01-02T00:00:00Z".into(), end: "2026-01-03T00:00:00Z".into() },
            baseline_total: Default::default(),
            recent_total: Default::default(),
            baseline_coverage: 1.0,
            min_executions: 1.0,
            threshold: 1.5,
            summary: format!("summary {VALUE}"),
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
                headline: format!("headline {VALUE}"),
                reason: Some(format!("reason {VALUE}")),
                context: vec![EventLink {
                    event: "e1".into(),
                    why: format!("reads {SCHEMA}.{TABLE} {VALUE}"),
                    strong: true,
                }],
            }],
            unchanged: 0,
            notes: vec![format!("note {VALUE}")],
            periods_from_scans: Some(format!("periods {VALUE}")),
            events: vec![ChangeEvent {
                id: "e1".into(),
                kind: EventKind::Table,
                source: EventSource::Database,
                action: Some(EventAction::Changed),
                at: "2026-01-02T00:00:00Z".into(),
                after: None,
                until: None,
                title: LocalizedText::raw(format!("title {VALUE}")),
                detail: Some(LocalizedText::raw(format!("detail {VALUE}"))),
                table: Some(format!("{SCHEMA}.{TABLE}")),
                object: Some(LOGIN.into()),
                minor: false,
                by: Some(LOGIN.into()),
                job_execution: None,
            }],
        };
        if let Err(error) = disclosure::changes(&mut changes, policy, &masker, roster) {
            out.push(("changes", format!("refusal {}", error.message)));
        } else {
            let again = changes.clone();
            let mut second = again;
            disclosure::changes(&mut second, policy, &masker, roster).ok();
            if second != changes {
                out.push(("changes", "second redaction changed the value".into()));
            }
            out.push(("changes", serde_json::to_string(&changes).unwrap()));
        }

        let mut advice = culprit_core::IndexAdvice {
            connection: "shop".into(),
            engine: Some(engine.clone()),
            taken_at: "2026-01-01T00:00:00Z".into(),
            counters: format!("counters {VALUE}"),
            notes: vec![format!("note {VALUE}")],
            candidates: vec![culprit_core::IndexCandidate {
                schema: SCHEMA.into(),
                table: TABLE.into(),
                keys: vec![COLUMN.into()],
                include: vec![],
                source: culprit_core::CandidateSource::PlanScan,
                reason: format!("because {VALUE}"),
                sql: Some(sql.into()),
                filter: Some(format!("{COLUMN} = '{VALUE}'")),
                widens: None,
                queries: vec![culprit_core::AdviceQuery {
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
        if let Err(error) = index_advice(&mut advice, policy, &masker, None, roster) {
            out.push(("index-advice", format!("refusal {}", error.message)));
        } else {
            out.push(("index-advice", serde_json::to_string(&advice).unwrap()));
        }
        out
    }

    #[cfg(feature = "notify")]
    fn alert_json(engine: &EngineId, sql: &str, roster: &culprit_core::Roster) -> String {
        let event = culprit_notify::RedactedAlertEvent {
            dedup_key: "leak-harness".into(),
            category: culprit_notify::AlertCategory::HighFinding,
            transition: culprit_notify::AlertTransition::Triggered,
            severity: culprit_notify::AlertSeverity::High,
            engine: Some(engine.clone()),
            resource_alias: "shop".into(),
            database_name: Some(DATABASE.into()),
            environment: Some("production".into()),
            headline: format!("headline {VALUE}"),
            summary: format!("summary {VALUE} {TABLE}"),
            culprit_query: Some(sql.into()),
            victim_summary: Some(format!("victim {VALUE}")),
            developer_action: Some(format!("action {VALUE}")),
            verification: Some(format!("verify {VALUE}")),
            proximity_marks: vec![format!("mark {VALUE}")],
            observed_at: "2026-01-01T00:00:00Z".into(),
            deep_link: None,
        };
        serde_json::to_string(&event.sanitized_in(roster)).unwrap()
    }

    #[test]
    fn private_values_never_leave_an_output() {
        let roster = crate::fixture_admission::fixture_roster();
        let options = ExportOptions { redact: true, ..Default::default() };
        let mut hits = Hits { rows: Vec::new(), accepted: 0, refused: 0 };
        for engine in engines() {
            let label = engine.as_str();
            let snapshot = plant(&engine);
            let sql = planted_sql();
            match culprit_core::ResolvedSnapshot::resolve(&snapshot, roster) {
                Ok(admitted) => {
                    hits.accepted += 1;
                    match culprit_core::redact::redact_snapshot_in(&admitted) {
                        Ok(shared) => {
                            let again = culprit_core::redact::redact_snapshot_in(
                                &culprit_core::ResolvedSnapshot::resolve(&shared, roster)
                                    .expect("redacted snapshot admits"),
                            );
                            let first = serde_json::to_string(&shared).unwrap();
                            match again {
                                Ok(second) => {
                                    let second = serde_json::to_string(&second).unwrap();
                                    if first != second {
                                        hits.rows.push(format!(
                                            "snapshot-wire | {label} | snapshot | second redaction changed it"
                                        ));
                                    }
                                }
                                Err(error) => hits.refusal("snapshot-wire", label, &format!("{error:?}")),
                            }
                            hits.output("snapshot-wire", label, "snapshot", &first);
                        }
                        Err(error) => hits.refusal("snapshot-wire", label, &error.message),
                    }
                }
                Err(error) => hits.refusal("snapshot-wire", label, &format!("{error:?}")),
            }

            for (surface, text) in disclosure_outputs(&engine, &sql, roster) {
                if let Some(message) = text.strip_prefix("refusal ") {
                    hits.refusal(surface, label, message);
                } else if text == "second redaction changed the value" {
                    hits.rows.push(format!("{surface} | {label} | changes | second redaction changed it"));
                } else {
                    hits.output(surface, label, surface, &text);
                }
            }

            let verification = culprit_core::Verification {
                connection: "shop".into(),
                before_report_id: None,
                after_report_id: None,
                before_taken_at: "2026-01-01T00:00:00Z".into(),
                after_taken_at: "2026-01-02T00:00:00Z".into(),
                summary: format!("checked {VALUE}"),
                findings: vec![culprit_core::VerifiedFinding {
                    id: format!("check:{TABLE}"),
                    title: format!("{TABLE} holds {VALUE}"),
                    status: culprit_core::VerifyStatus::StillPresent,
                    before: Some(VALUE.into()),
                    after: None,
                    note: Some(markup_probe()),
                }],
                new_findings: vec![],
            };
            hits.output("verification-markdown", label, "summary", &verification_markdown(&verification, &options));

            match culprit_core::analysis::analyze_admitted(snapshot, &[], roster, roster.require(&engine).unwrap()) {
                Ok(report) => {
                    let admitted = culprit_core::ResolvedReport::resolve(&report, roster).unwrap();
                    match disclosure::report(&admitted) {
                        Ok(shared) => {
                            hits.output("share-json", label, "report", &serde_json::to_string(&shared).unwrap())
                        }
                        Err(error) => hits.refusal("share-json", label, &error.message),
                    }
                    match report_markdown_in(&admitted, &options) {
                        Ok(markdown) => hits.output("report-markdown", label, "markdown", &markdown),
                        Err(error) => hits.refusal("report-markdown", label, &error.message),
                    }
                    match report_html_in(&admitted, &options) {
                        Ok(html) => hits.output("report-html", label, "html", &html),
                        Err(error) => hits.refusal("report-html", label, &error.message),
                    }
                }
                Err(error) => hits.refusal("report", label, &error.message),
            }

            #[cfg(feature = "notify")]
            hits.output("alert", label, "event", &alert_json(&engine, &sql, roster));
        }

        let mut mismatched = plant(&engine_ids::POSTGRES);
        mismatched.identity = Some(DatabaseIdentity::server(engine_ids::MYSQL, DATABASE, HOST, 1, None));
        match culprit_core::ResolvedSnapshot::resolve(&mismatched, roster) {
            Err(error) => hits.refusal("snapshot-wire", "postgres", &format!("{error:?}")),
            Ok(_) => hits.rows.push("snapshot-wire | postgres | identity | a mismatched engine was accepted".into()),
        }
        let cases = hits.accepted + hits.refused;
        assert!(
            hits.accepted * 2 >= cases,
            "refusing every input would hide a leak: {cases} cases, {} accepted",
            hits.accepted
        );
        assert!(hits.rows.is_empty(), "private values left an output:\n{}", hits.rows.join("\n"));
    }

    fn straddling(clip: usize) -> String {
        let marker_at = clip.saturating_sub(3);
        format!("SELECT {COLUMN} FROM {SCHEMA}.{TABLE} WHERE {COLUMN} = '{}{VALUE}'", "a".repeat(marker_at))
    }

    #[test]
    fn a_value_marker_that_straddles_a_clip_never_survives() {
        let roster = crate::fixture_admission::fixture_roster();
        for engine in engines() {
            let profile = crate::fixture_admission::fixture_engine(&engine).spec();
            for clip in CLIP_LENGTHS {
                let sql = straddling(clip);
                let redacted = culprit_core::redact::redact_sql_for_grammar(&sql, profile.grammar());
                assert!(value_hit(&redacted, VALUE).is_none(), "{} clip {clip}: {redacted}", engine.as_str());
                assert_eq!(culprit_core::redact::redact_sql_for_grammar(&redacted, profile.grammar()), redacted);
                let mut deadlock = opposite(&sql, "SELECT 1");
                culprit_core::deadlock::redact_in(&mut deadlock, profile);
                let story = format!("{} {}", deadlock.headline, deadlock.explanation);
                assert!(value_hit(&story, VALUE).is_none(), "{} deadlock clip {clip}: {story}", engine.as_str());
                let _ = roster;
            }
        }
    }

    proptest! {
        #![proptest_config(config(8))]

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
            let profile = crate::fixture_admission::fixture_engine(&engine).spec();
            let sql = format!(
                "SELECT {COLUMN} FROM {SCHEMA}.{TABLE}{piece} WHERE {COLUMN} = '{}{VALUE}'",
                "b".repeat(offset)
            );
            let redacted = culprit_core::redact::redact_sql_for_grammar(&sql, profile.grammar());
            prop_assert!(value_hit(&redacted, VALUE).is_none(), "{redacted}");
            prop_assert!(name_cut(&redacted, COLUMN).is_none(), "{redacted}");
            prop_assert!(name_cut(&redacted, TABLE).is_none(), "{redacted}");
            prop_assert_eq!(culprit_core::redact::redact_sql_for_grammar(&redacted, profile.grammar()), redacted);
            let mut deadlock = opposite(&sql, "SELECT 1");
            culprit_core::deadlock::redact_in(&mut deadlock, profile);
            let story = format!("{} {}", deadlock.headline, deadlock.explanation);
            prop_assert!(value_hit(&story, VALUE).is_none(), "{story}");
        }
    }
}
