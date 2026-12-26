//! Rule S1 & S2 failing-first corpus: always-masked values, multi-mode double quotes, and amended NULL rule.

use super::{all_engines, assert_sql_clean, grammar_of};
use culprit_model::sql::redact_sql_for_grammar;

#[test]
fn s2_always_masks_numbers_booleans_hex_uuids_and_typed_strings() {
    for engine in all_engines() {
        assert_sql_clean(
            &engine,
            "SELECT CAST(x AS varchar(64)), CONVERT(nvarchar(200), y, 121), CHAR(83) FROM t LIMIT 50",
            &["121", "83", "50"],
        );
        assert_sql_clean(
            &engine,
            "SELECT TOP 100 id FROM dbo.orders WHERE active = true AND deleted = false AND raw = 0xDEADBEEF",
            &["100", "true", "false", "DEADBEEF"],
        );
        assert_sql_clean(
            &engine,
            "SELECT 550e8400-e29b-41d4-a716-446655440000, b'1010', X'4142', N'secret', _utf8mb4'secret', DATE'2026-01-01', U&'sec\\0061'",
            &["550e8400", "e29b", "1010", "4142", "secret", "2026-01-01", "0061"],
        );
        // `char(83)` is a call with a value in several engines, and no type is 987,654 long.
        assert_sql_clean(&engine, "CREATE TABLE t (a bool CHECK (NOT char(83) = 'x'))", &["83", "'x'"]);
        assert_sql_clean(
            &engine,
            "CREATE TABLE t (a text DEFAULT CASE WHEN flag THEN char(65) ELSE varchar(987654) END)",
            &["65", "987654"],
        );
        let cast = "SELECT CAST(x AS char(36)) FROM t WHERE y = char(65)";
        assert!(assert_sql_clean(&engine, cast, &["65"]).contains("char(36)"), "{engine:?}");
        // R42a-L1: 16+ letter-only hex hashes are masked just like mixed-digit hex hashes.
        assert_eq!(
            assert_sql_clean(&engine, "SELECT deadbeefcafebabe FROM t", &["deadbeef", "cafebabe"]),
            "SELECT ? FROM t",
            "{engine:?}"
        );
    }

    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
    ] {
        let out = assert_sql_clean(&engine, "SELECT $$secret_body$$, $tag$secret_body$tag$", &["secret_body"]);
        assert_eq!(out, "SELECT '?', '?'", "{engine:?}");
    }

    // ClickHouse native Unicode quotes: ‘...’ is always a string literal; “...” is an identifier in all modes.
    let ch = culprit_portable_roster::engine_ids::CLICKHOUSE;
    let out = assert_sql_clean(
        &ch,
        "SELECT \u{2018}secret_unicode_str\u{2019}, \u{201c}col_name\u{201d} FROM t",
        &["secret_unicode_str"],
    );
    assert!(out.contains("col_name"), "ClickHouse Unicode identifier should survive: {out}");
}

#[test]
fn unicode_identifier_tokens_follow_the_owning_grammar_and_shared_content_bounds() {
    let owner = culprit_portable_roster::engine_ids::CLICKHOUSE;
    let grammar = grammar_of(&owner);
    let query = "SELECT “orders”.“status” FROM “shop”.“orders”";
    assert_eq!(assert_sql_clean(&owner, query, &[]), query);
    assert!(grammar.is_valid_quoted_identifier_token("“col_name”"));
    assert!(!grammar_of(&culprit_portable_roster::engine_ids::POSTGRES).is_valid_quoted_identifier_token("“col_name”"));
    for token in ["‘private’", "“”", "“unterminated", "“a””tail”", "“a\u{202e}tail”", &format!("“{}”", "a".repeat(129))]
    {
        assert!(!grammar.is_valid_quoted_identifier_token(token), "{token:?}");
    }
}

#[test]
fn s2_multi_mode_double_quotes_and_native_identifiers() {
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
    ] {
        let out = redact_sql_for_grammar(r#"SELECT "orders"."id" FROM "public"."orders""#, grammar_of(&engine));
        assert!(out.contains(r#""orders""#) && out.contains(r#""id""#), "{engine:?}: {out}");
    }
    // Policy S2: where "x" can be a name or a text, it is masked to "?" on MySQL, SQL Server, and SQLite.
    for engine in [
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        let out = assert_sql_clean(&engine, r#"SELECT "secret_val" FROM t"#, &["secret_val"]);
        assert_eq!(out, r#"SELECT "?" FROM t"#, "{engine:?}");
        for (sql, expected) in [
            (r#"SELECT "o"."id" AS "n" FROM "orders" "o""#, r#"SELECT "o"."id" AS "n" FROM "orders" "?""#),
            (r#"SELECT 1 FROM "a" JOIN "b" ON "a"."x" = "v""#, r#"SELECT ? FROM "a" JOIN "b" ON "a"."x" = "?""#),
            (r#"INSERT INTO "t" ("a", "b") VALUES ("v", "w")"#, r#"INSERT INTO "t" ("a", "b") VALUES ("?", "?")"#),
            (r#"INSERT INTO t VALUES ("v")"#, r#"INSERT INTO t VALUES ("?")"#),
            (r#"SELECT TRIM("v" FROM "w") FROM t"#, r#"SELECT TRIM("?" FROM "?") FROM t"#),
            (r#"SELECT a FROM t WHERE a IS DISTINCT FROM "v""#, r#"SELECT a FROM t WHERE a IS DISTINCT FROM "?""#),
            (r#"INSERT INTO t (SELECT a, "v" FROM s)"#, r#"INSERT INTO t (SELECT a, "?" FROM s)"#),
            (r#"SELECT CAST("v" AS "w") FROM t"#, r#"SELECT CAST("?" AS "?") FROM t"#),
            (r#"UPDATE "t" SET a = "v""#, r#"UPDATE "t" SET a = "?""#),
        ] {
            assert_eq!(assert_sql_clean(&engine, sql, &[]), expected, "{engine:?}");
        }
        let listed = |word: &str| word == "status";
        let statement = r#"SELECT 1 FROM t WHERE "status" = "paid""#;
        let expected = r#"SELECT ? FROM t WHERE "status" = "?""#;
        assert_eq!(culprit_model::sql::redact_scanned_sql(statement, grammar_of(&engine), &listed), expected);
    }
    // The name of a database is always shown. After another first word a name is shown when the scan lists it.
    let shown = |sql: &str| {
        let grammar = grammar_of(&culprit_portable_roster::engine_ids::CLICKHOUSE);
        culprit_model::sql::redact_scanned_sql(sql, grammar, &|word| word == "shop")
    };
    assert_eq!(shown("CREATE DATABASE shop"), "CREATE DATABASE shop");
    assert_eq!(shown("CREATE DATABASE `shop` COMMENT 'paid'"), "CREATE DATABASE `shop` …");
    assert_eq!(shown("CREATE DATABASE other"), "CREATE DATABASE other");
    assert_eq!(shown("USE shop"), "USE shop");
    assert_eq!(shown("USE other"), "USE …");
    assert_eq!(shown("shop 'paid'"), "…");
    for engine in [
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::SQLITE,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
    ] {
        let out = redact_sql_for_grammar("SELECT `orders`.`id` FROM `orders`", grammar_of(&engine));
        assert!(out.contains("`orders`") && out.contains("`id`"), "{engine:?}: {out}");
    }
    for engine in [culprit_portable_roster::engine_ids::MSSQL, culprit_portable_roster::engine_ids::SQLITE] {
        let out = redact_sql_for_grammar("SELECT [dbo].[orders].[id] FROM [dbo].[orders]", grammar_of(&engine));
        assert!(out.contains("[orders]") && out.contains("[id]"), "{engine:?}: {out}");
    }
}

#[test]
fn s2_null_is_masked_except_immediately_after_is_or_not() {
    for engine in all_engines() {
        let grammar = grammar_of(&engine);
        assert_eq!(
            redact_sql_for_grammar("SELECT * FROM t WHERE a IS NULL AND b IS NOT NULL", grammar),
            "SELECT * FROM t WHERE a IS NULL AND b IS NOT NULL",
            "{engine:?}"
        );
        assert_eq!(
            redact_sql_for_grammar("CREATE TABLE t (a int NOT NULL)", grammar),
            "CREATE TABLE t (a int NOT NULL)",
            "{engine:?}"
        );
        assert_eq!(
            redact_sql_for_grammar("SELECT * FROM t WHERE a IS /* x */ NULL", grammar),
            "SELECT * FROM t WHERE a IS /* … */ NULL",
            "{engine:?}"
        );
        assert_eq!(
            redact_sql_for_grammar("INSERT INTO t VALUES (1, NULL)", grammar),
            "INSERT INTO t VALUES (?, ?)",
            "{engine:?}"
        );
        assert_eq!(redact_sql_for_grammar("UPDATE t SET a = NULL", grammar), "UPDATE t SET a = ?", "{engine:?}");
        assert_eq!(redact_sql_for_grammar("SELECT COALESCE(a, NULL)", grammar), "SELECT COALESCE(a, ?)", "{engine:?}");
        assert_eq!(
            redact_sql_for_grammar("SELECT * FROM t WHERE a IS DISTINCT FROM NULL", grammar),
            "SELECT * FROM t WHERE a IS DISTINCT FROM ?",
            "{engine:?}"
        );
        assert_sql_clean(&engine, "SELECT * FROM t WHERE a IS 'NULL'", &["NULL"]);
        if engine == culprit_portable_roster::engine_ids::MYSQL
            || engine == culprit_portable_roster::engine_ids::MSSQL
            || engine == culprit_portable_roster::engine_ids::SQLITE
        {
            assert_sql_clean(&engine, r#"SELECT * FROM t WHERE a IS "NULL""#, &["NULL"]);
        }
    }
}

#[test]
fn s2_wildcard_shape_applies_only_directly_after_declared_pattern_operators() {
    for engine in all_engines() {
        let grammar = grammar_of(&engine);
        assert_eq!(
            redact_sql_for_grammar(
                "SELECT * FROM t WHERE a = '%secret%' AND b LIKE '%vip%' AND c LIKE '%tail' AND d LIKE 'head%' AND e LIKE 'exact'",
                grammar,
            ),
            "SELECT * FROM t WHERE a = '?' AND b LIKE '%?%' AND c LIKE '%?' AND d LIKE '?%' AND e LIKE '?'",
            "{engine:?}"
        );
    }
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        let grammar = grammar_of(&engine);
        assert_eq!(
            redact_sql_for_grammar(
                "SELECT * FROM t WHERE a ILIKE '%x%' AND b ~~ '%y' AND c ~~* 'z%' AND d !~~ '%w%' AND e !~~* '%q'",
                grammar,
            ),
            "SELECT * FROM t WHERE a ILIKE '%?%' AND b ~~ '%?' AND c ~~* '?%' AND d !~~ '%?%' AND e !~~* '%?'",
            "{engine:?}"
        );
    }
}
