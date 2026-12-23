//! A dotted name keeps all its parts. Only literals and parts that can't be a name are masked.

use super::{assert_expr_clean, assert_sql_clean, grammar_of};
use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES, SQLITE, YUGABYTE};

#[test]
fn a_dotted_name_keeps_every_part_beside_a_masked_literal() {
    for engine in super::all_engines() {
        for name in [
            "orders",
            "shop.orders",
            "archive.shop.orders",
            "reports.archive.shop.orders",
            "archive..orders",
            "….shop.orders",
        ] {
            let sql = |value: &str| format!("SELECT a.id, {name}.* FROM {name} a WHERE a.note = {value}");
            assert_eq!(assert_sql_clean(&engine, &sql("'CANARY'"), &["CANARY"]), sql("'?'"), "{engine:?}");
            let expression = |value: &str| format!("{name}.id = {value}");
            assert_eq!(
                assert_expr_clean(&engine, &expression("'CANARY'"), &["CANARY"]),
                expression("'?'"),
                "{engine:?}"
            );
        }
    }
    for (engine, name) in [
        (MSSQL, "[reports].[archive].[shop].[orders]"),
        (POSTGRES, r#""archive"."shop"."orders""#),
        (YUGABYTE, r#""archive"."shop"."orders""#),
        (MYSQL, "`archive`.`orders`"),
        (CLICKHOUSE, "“archive”.“orders”"),
        (SQLITE, r#""archive"."orders""#),
    ] {
        let sql = |value: &str| format!("SELECT id FROM {name} WHERE note = {value}");
        assert_eq!(assert_sql_clean(&engine, &sql("'CANARY'"), &["CANARY"]), sql("'?'"), "{engine:?}");
    }
}

#[test]
fn schema_changes_and_writes_keep_the_whole_target() {
    for (engine, sql) in [
        (
            MYSQL,
            "CREATE VIEW IF NOT EXISTS archive.today AS SELECT a.id FROM archive.orders a JOIN archive.lines b ON a.id = b.id",
        ),
        (POSTGRES, "DROP TABLE IF EXISTS archive.shop.orders, archive.shop.lines"),
        (SQLITE, "CREATE INDEX IF NOT EXISTS archive.by_status ON orders (status)"),
        (MYSQL, "DROP INDEX by_status ON archive.orders"),
        (POSTGRES, "CREATE TABLE copy (LIKE archive.shop.orders INCLUDING ALL)"),
        (MYSQL, "ALTER TABLE archive.orders RENAME TO archive.old_orders"),
        (POSTGRES, "ALTER SEQUENCE IF EXISTS archive.shop.ids RESTART"),
    ] {
        assert_eq!(assert_sql_clean(&engine, sql, &[]), sql, "{engine:?}");
    }
    for (engine, sql, expected) in [
        (
            MYSQL,
            "INSERT LOW_PRIORITY IGNORE archive.orders VALUES (1)",
            "INSERT LOW_PRIORITY IGNORE archive.orders VALUES (?)",
        ),
        (MSSQL, "DELETE TOP (10) archive.dbo.orders WHERE id = 1", "DELETE TOP (?) archive.dbo.orders WHERE id = ?"),
        (
            MSSQL,
            "UPDATE TOP (10) archive.dbo.orders SET active = 1",
            "UPDATE TOP (?) archive.dbo.orders SET active = ?",
        ),
    ] {
        assert_eq!(assert_sql_clean(&engine, sql, &[]), expected, "{engine:?}");
    }
}

#[test]
fn invalid_name_parts_are_withheld_without_losing_the_rest_of_the_statement() {
    for engine in super::all_engines() {
        let grammar = grammar_of(&engine);
        for invalid in ["\u{202e}", "\u{200b}", "\u{7f}", "\u{2028}", &"a".repeat(129)] {
            let quoted = grammar.quote_strict(&format!("orders{invalid}CANARY")).unwrap();
            let sql = format!("SELECT {quoted} FROM t");
            let expected = if quoted.starts_with('"')
                && grammar.modes.iter().any(|mode| mode.double_quote == culprit_model::dialect::DoubleQuote::String)
            {
                r#"SELECT "?" FROM t"#
            } else {
                "SELECT … FROM t"
            };
            assert_eq!(assert_sql_clean(&engine, &sql, &["CANARY"]), expected, "{engine:?}");
            assert!(culprit_model::sql::redact_identifier_chain_for_grammar(&quoted, grammar).is_none());
        }
    }
}
