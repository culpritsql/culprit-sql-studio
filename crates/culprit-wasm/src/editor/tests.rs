use super::{editor_policy, prepare_captured_query, prepare_editor_sql};
use culprit_model::sql;
use serde_json::{Value, json};

fn reply(result: Result<String, String>) -> Value {
    serde_json::from_str(&result.unwrap()).unwrap()
}

#[test]
fn batch_boundaries_follow_the_registered_grammar() {
    for (engine, first, separator, unambiguous_read) in [
        ("postgres", "SELECT id$tag$", ";", true),
        ("postgres", r"SELECT 'C:\' -- trailing", "\n;", true),
        ("yugabyte", "SELECT $tag$; <table>$tag$", ";", true),
        ("mssql", "SELECT [<table>]", "\rGO\r", true),
        ("mysql", r#"SELECT "a\";b", `x;y` # ; comment"#, "\n;", false),
        ("mysql", r#"SELECT "a"";b", `x;y` # ; comment"#, "\n;", true),
        ("mysql", r"SELECT `a\`", ";", true),
        ("clickhouse", r"SELECT `a\`;b`", ";", true),
        ("sqlite", "SELECT [<column>], '<table>'", ";", true),
    ] {
        let sql = format!("{first}{separator}SELECT 2; SELECT * FROM <table>;");
        let response = reply(prepare_editor_sql(engine, &sql, false));
        assert_eq!(
            response["Ok"],
            json!({ "statements": [first, "SELECT 2"], "can_open": unambiguous_read }),
            "{engine}: {first}"
        );
        if !unambiguous_read {
            let writable = reply(prepare_editor_sql(engine, &sql, true));
            assert_eq!(writable["Ok"], json!({ "statements": [first, "SELECT 2"], "can_open": true }), "{engine}");
        }
    }
    let script = "SELECT 1\nGO\nSELECT 2";
    assert_eq!(reply(prepare_editor_sql("postgres", script, false))["Ok"]["statements"], json!([script]));
    let cr = "SELECT 1 -- comment\r; SELECT 2;";
    assert_eq!(reply(prepare_editor_sql("sqlite", cr, false))["Ok"]["statements"], json!([cr]));
    assert_eq!(
        reply(prepare_editor_sql("mssql", cr, false))["Ok"]["statements"],
        json!(["SELECT 1 -- comment", "SELECT 2"])
    );
}

#[test]
fn compiled_values_replace_only_native_bind_tokens() {
    let source = "(@p1 int, @p2 decimal(6,3)) SELECT @P1, @P2, @p1, '@p1', [@p2], @@p1, /* @p2 */ 2 -- @p2";
    let compiled = "@p1=N'ten,ant', @p2=(42)";
    let reply = reply(prepare_captured_query("mssql", source, None, Some(compiled.into())));
    assert_eq!(
        reply["Ok"],
        json!({
            "parameters":"@p1 int, @p2 decimal(6,3)", "body":"SELECT N'ten,ant', 42, N'ten,ant', '@p1', [@p2], @@p1, /* @p2 */ 2 -- @p2",
            "substituted":true, "placeholders":0, "can_open":true
        })
    );
}

#[test]
fn bindings_cannot_inject_additional_statement_text() {
    let policy = editor_policy("mssql").unwrap();
    for compiled in ["@p1=(1); SELECT 3", "@p1=N'not closed", "@p1=1 -- comment", "@p1=(SELECT 3)"] {
        let prepared = sql::prepare_captured_query(policy, "SELECT @P1", None, Some(compiled));
        assert_eq!(prepared.body, "SELECT @P1", "{compiled}");
        assert_eq!(prepared.placeholders, 1);
        assert!(!prepared.substituted);
    }
}

#[test]
fn parameterized_writes_and_bulky_unbound_reads_have_no_editor_action() {
    let policy = editor_policy("mssql").unwrap();
    for sql in [
        "UPDATE [dbo].[orders] SET [status] = @par0 WHERE [id] = @par1",
        "(@P1 int, @P2 int) DELETE FROM [dbo].[orders] WHERE [id] = @P1 AND [customer_id] = @P2",
        "WITH matches AS (SELECT 1) DELETE FROM [dbo].[orders] WHERE [id] = @P1",
    ] {
        let prepared = sql::prepare_captured_query(policy, sql, None, Some("@p1=1, @p2=(2)"));
        assert!(!prepared.can_open, "{sql}");
    }
    let params = (0..85).map(|i| format!("@par{i}")).collect::<Vec<_>>().join(", ");
    for verb in ["SELECT *", "DELETE"] {
        let text = format!("{verb} FROM [dbo].[orders] WHERE [id] IN ({params})");
        let prepared = sql::prepare_captured_query(policy, &text, None, None);
        assert_eq!(prepared.placeholders, 85);
        assert!(!prepared.can_open);
    }
    assert!(sql::prepare_captured_query(policy, "SELECT @par0, @par1", None, None).can_open);
}

#[test]
fn local_preparation_requires_a_registered_engine() {
    for response in [
        prepare_editor_sql("eighth", "SELECT 1", true),
        prepare_captured_query("eighth", "SELECT 1", None, None),
        super::editor_preview("eighth", "{}"),
    ] {
        assert_eq!(reply(response)["Err"]["code"], "invalid_input");
    }
}

#[test]
fn read_only_editor_admission_matches_grammar_and_side_effect_policies() {
    let admits_read = |engine: &str, statement: &str| {
        let response = reply(prepare_editor_sql(engine, statement, false));
        response["Ok"]["can_open"].as_bool() == Some(true)
    };

    assert!(admits_read("postgres", "WITH cte AS (SELECT 1) SELECT * FROM cte"));
    assert!(admits_read("mssql", "WITH cte AS (SELECT 1) SELECT * FROM cte"));
    assert!(admits_read("mysql", "SHOW TABLES"));
    assert!(admits_read("mysql", "DESCRIBE orders"));
    assert!(admits_read("clickhouse", "SHOW TABLES"));
    assert!(admits_read("postgres", "TABLE orders"));

    // SQLite PRAGMA statements can mutate server/database state without `=`, whereas table-valued
    // `pragma_table_info('t')` is a pure read; `show_writes = true` still admits raw PRAGMA text.
    assert!(!admits_read("sqlite", "PRAGMA table_info(t)"));
    assert!(!admits_read("sqlite", "EXPLAIN PRAGMA table_info(t)"));
    assert!(admits_read("sqlite", "SELECT * FROM pragma_table_info('t')"));
    assert_eq!(
        reply(prepare_editor_sql("sqlite", "PRAGMA table_info(t)", true))["Ok"],
        json!({ "statements": ["PRAGMA table_info(t)"], "can_open": true })
    );

    // Side-effecting and mutating forms inside read-shaped statements are rejected when `show_writes = false`.
    assert!(!admits_read("postgres", "SELECT pg_advisory_lock(1)"));
    assert!(!admits_read("postgres", "SELECT pg_terminate_backend(42)"));
    assert!(!admits_read("postgres", "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d"));
    assert!(!admits_read("postgres", "SELECT * INTO t2 FROM t"));
    assert!(!admits_read("postgres", "EXPLAIN ANALYZE SELECT 1"));
    assert!(!admits_read("postgres", "UPDATE t SET x = 1"));
    assert!(!admits_read("mysql", "SELECT get_lock('k', 1)"));
    assert!(!admits_read("mssql", "SELECT NEXT VALUE FOR dbo.seq"));
    assert!(!admits_read("yugabyte", "SELECT yb_cancel_transaction('x')"));
    assert!(admits_read("yugabyte", "SELECT * FROM yb_servers()"));
    assert!(!admits_read("clickhouse", "SELECT * FROM url('https://example.invalid/data.csv', 'CSV')"));

    // Parity check: every registered engine's editor read safety matches the built-in portable roster's `reads_only_for_grammar`.
    let roster = culprit_portable_roster::builtin_roster();
    let corpus = [
        "SELECT 1",
        "WITH cte AS (SELECT 1) SELECT * FROM cte",
        "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
        "VALUES (1, 2)",
        "TABLE orders",
        "SHOW TABLES",
        "DESCRIBE orders",
        "DESC orders",
        "EXPLAIN SELECT 1",
        "EXPLAIN ANALYZE SELECT 1",
        "EXPLAIN PRAGMA table_info(t)",
        "PRAGMA table_info(t)",
        "SELECT * FROM pragma_table_info('t')",
        "SELECT pg_advisory_lock(1)",
        "SELECT pg_wal_lsn_diff('0/10', '0/0')",
        "SELECT pg_switch_wal()",
        "SELECT yb_servers()",
        "SELECT yb_terminate_session(1)",
        "SELECT get_lock('k', 1)",
        "SELECT load_extension('x')",
        "SELECT * FROM openquery(srv, 'SELECT 1')",
        "SELECT * FROM file('a.csv')",
        "SELECT NEXT VALUE FOR seq",
        "SELECT * FROM t FOR SHARE",
        "SELECT * INTO t2 FROM t",
        "UPDATE t SET x = 1",
    ];
    for engine in roster.engines() {
        let tag = engine.id();
        for statement in corpus {
            let expected = sql::reads_only_for_grammar(statement, engine);
            assert_eq!(admits_read(tag.as_str(), statement), expected, "{tag}: {statement}");
        }
    }
}
