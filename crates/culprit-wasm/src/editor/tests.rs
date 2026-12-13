use super::{editor_policy, prepare_captured_query, prepare_editor_sql};
use culprit_model::sql;
use serde_json::{Value, json};

fn reply(result: Result<String, String>) -> Value {
    serde_json::from_str(&result.unwrap()).unwrap()
}

#[test]
fn batch_boundaries_follow_the_registered_grammar() {
    for (engine, first, separator) in [
        ("postgres", "SELECT id$tag$", ";"),
        ("postgres", r"SELECT 'C:\' -- trailing", "\n;"),
        ("yugabyte", "SELECT $tag$; <table>$tag$", ";"),
        ("mssql", "SELECT [<table>]", "\rGO\r"),
        ("mysql", r#"SELECT "a\";b", `x;y` # ; comment"#, "\n;"),
        ("mysql", r"SELECT `a\`", ";"),
        ("clickhouse", r"SELECT `a\`;b`", ";"),
        ("sqlite", "SELECT [<column>], '<table>'", ";"),
    ] {
        let sql = format!("{first}{separator}SELECT 2; SELECT * FROM <table>;");
        let response = reply(prepare_editor_sql(engine, &sql, false));
        assert_eq!(response["Ok"], json!({ "statements": [first, "SELECT 2"], "can_open": true }), "{engine}");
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
