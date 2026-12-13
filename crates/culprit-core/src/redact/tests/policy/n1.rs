//! Rule N1 failing-first corpus: dotted names of 3+ parts keep the last two behind one `…`; empty parts keep only last.

use super::{assert_sql_clean, grammar_of};
use culprit_model::sql::redact_sql_for_grammar;

#[test]
fn n1_three_plus_part_names_keep_last_two_and_empty_parts_keep_only_last() {
    let mssql = culprit_portable_roster::engine_ids::MSSQL;
    assert_eq!(
        assert_sql_clean(&mssql, "SELECT * FROM prod_srv.prod_db.dbo.orders", &["prod_srv", "prod_db"]),
        "SELECT * FROM ….dbo.orders"
    );
    assert_eq!(
        assert_sql_clean(&mssql, "SELECT * FROM [prod_srv].[prod_db].[dbo].[orders]", &["prod_srv", "prod_db"]),
        "SELECT * FROM ….[dbo].[orders]"
    );
    assert_eq!(
        assert_sql_clean(&mssql, "SELECT * FROM prod_srv..dbo.orders", &["prod_srv", "dbo"]),
        "SELECT * FROM ….orders"
    );
    assert_eq!(assert_sql_clean(&mssql, "SELECT * FROM db..t", &["db"]), "SELECT * FROM ….t");
    // Second pass passes `…` through unchanged (idempotent).
    assert_eq!(redact_sql_for_grammar("SELECT * FROM ….dbo.orders", grammar_of(&mssql)), "SELECT * FROM ….dbo.orders");

    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        assert_eq!(
            assert_sql_clean(&engine, "SELECT * FROM prod_db.public.orders", &["prod_db"]),
            "SELECT * FROM ….public.orders",
            "{engine:?}"
        );
        assert_eq!(
            assert_sql_clean(&engine, r#"SELECT * FROM "prod_db"."public"."orders""#, &["prod_db"]),
            r#"SELECT * FROM …."public"."orders""#,
            "{engine:?}"
        );
    }

    assert_eq!(
        assert_sql_clean(
            &culprit_portable_roster::engine_ids::MYSQL,
            "SELECT `shop`.`orders`.`id` FROM orders",
            &["shop"]
        ),
        "SELECT ….`orders`.`id` FROM orders"
    );

    for engine in super::all_engines() {
        assert_eq!(
            assert_sql_clean(&engine, "SELECT prod_db.orders.* FROM orders", &["prod_db"]),
            "SELECT ….orders.* FROM orders",
            "{engine:?}"
        );
        // R42a-H2: empty parts before `*` (`secret_db...*`, `secret_db..*`, `secret_db....*`) keep only `*`.
        for sql in [
            "SELECT secret_db...* FROM orders",
            "SELECT secret_db..* FROM orders",
            "SELECT secret_db....* FROM orders",
            "SELECT secret_srv.secret_db..* FROM orders",
        ] {
            assert_eq!(
                assert_sql_clean(&engine, sql, &["secret_db", "secret_srv"]),
                "SELECT ….* FROM orders",
                "{engine:?} on {sql}"
            );
        }
    }
}

#[test]
fn columns_and_relation_targets_keep_their_own_qualifiers() {
    for engine in super::all_engines() {
        let grammar = grammar_of(&engine);
        let (relation, column) = if grammar.two_part_relation_leads_with_database {
            ("orders", "orders.id")
        } else {
            ("public.orders", "public.orders.id")
        };
        let sql = format!("SELECT {column}, canary_db.{column} FROM canary_db.{relation}");
        let expected = format!("SELECT {column}, ….{column} FROM ….{relation}");
        assert_eq!(assert_sql_clean(&engine, &sql, &["canary_db"]), expected, "{engine:?}");
        let expression = format!("{column} = canary_db.{column}");
        assert_eq!(super::assert_expr_clean(&engine, &expression, &["canary_db"]), format!("{column} = ….{column}"));
    }
}

#[test]
fn schema_ddl_keeps_target_position_through_modifiers_lists_and_index_owners() {
    use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES, SQLITE, YUGABYTE};
    for engine in [MYSQL, CLICKHOUSE, SQLITE] {
        let sql = "CREATE VIEW IF NOT EXISTS private_db.today AS SELECT a.id FROM private_db.orders a JOIN private_db.lines b ON a.id = b.id";
        let expected = "CREATE VIEW IF NOT EXISTS ….today AS SELECT a.id FROM ….orders a JOIN ….lines b ON a.id = b.id";
        assert_eq!(assert_sql_clean(&engine, sql, &["private_db"]), expected, "{engine:?}");
    }
    for engine in [POSTGRES, YUGABYTE, MSSQL] {
        let sql = "DROP TABLE IF EXISTS private_db.shop.orders, private_db.shop.lines";
        let expected = "DROP TABLE IF EXISTS ….shop.orders, ….shop.lines";
        assert_eq!(assert_sql_clean(&engine, sql, &["private_db"]), expected, "{engine:?}");
    }
    for (engine, sql, expected) in [
        (
            SQLITE,
            "CREATE INDEX IF NOT EXISTS private_db.by_status ON orders (status)",
            "CREATE INDEX IF NOT EXISTS ….by_status ON orders (status)",
        ),
        (MYSQL, "DROP INDEX by_status ON private_db.orders", "DROP INDEX by_status ON ….orders"),
        (
            POSTGRES,
            "CREATE TABLE copy (LIKE private_db.shop.orders INCLUDING ALL)",
            "CREATE TABLE copy (LIKE ….shop.orders INCLUDING ALL)",
        ),
        (MYSQL, "CREATE TABLE private_db.copy LIKE private_db.orders", "CREATE TABLE ….copy LIKE ….orders"),
        (
            MYSQL,
            "ALTER TABLE private_db.orders RENAME TO private_db.old_orders",
            "ALTER TABLE ….orders RENAME TO ….old_orders",
        ),
        (
            POSTGRES,
            "ALTER SEQUENCE IF EXISTS private_db.shop.ids RESTART",
            "ALTER SEQUENCE IF EXISTS ….shop.ids RESTART",
        ),
    ] {
        assert_eq!(assert_sql_clean(&engine, sql, &["private_db"]), expected, "{engine:?}");
    }
}

#[test]
fn dml_keeps_the_target_when_the_introducing_preposition_is_optional() {
    use culprit_portable_roster::engine_ids::{MSSQL, MYSQL};
    for (engine, sql, expected) in [
        (
            MYSQL,
            "INSERT LOW_PRIORITY IGNORE private_db.orders VALUES (1)",
            "INSERT LOW_PRIORITY IGNORE ….orders VALUES (?)",
        ),
        (MYSQL, "REPLACE private_db.orders VALUES (1)", "REPLACE ….orders VALUES (?)"),
        (
            MYSQL,
            "UPDATE LOW_PRIORITY IGNORE private_db.orders SET active = 1",
            "UPDATE LOW_PRIORITY IGNORE ….orders SET active = ?",
        ),
        (MSSQL, "DELETE TOP (10) private_db.dbo.orders WHERE id = 1", "DELETE TOP (?) ….dbo.orders WHERE id = ?"),
        (MSSQL, "UPDATE TOP (10) private_db.dbo.orders SET active = 1", "UPDATE TOP (?) ….dbo.orders SET active = ?"),
    ] {
        assert_eq!(assert_sql_clean(&engine, sql, &["private_db"]), expected, "{engine:?}");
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
