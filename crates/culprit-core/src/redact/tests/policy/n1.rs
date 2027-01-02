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

/// A server's own text of a statement has it for a list of values. Without this, nobody could read any such statement.
#[test]
fn a_list_that_the_server_left_out_hides_nothing_else() {
    for engine in super::all_engines() {
        for (sql, shown) in [
            ("SELECT id FROM orders WHERE state IN (...) AND total > ?", None),
            ("INSERT INTO orders ( id , state ) VALUES (...)", None),
            ("INSERT INTO orders VALUES (...) /* , ... */", Some("INSERT INTO orders VALUES (...) /* … */")),
            (
                "SELECT id FROM orders WHERE id IN ( ... ) AND note = 'CANARY'",
                Some("SELECT id FROM orders WHERE id IN ( ... ) AND note = '?'"),
            ),
            ("DELETE FROM orders WHERE id IN (/* CANARY */ ...)", Some("DELETE FROM orders WHERE id IN (/* … */ ...)")),
            ("DELETE FROM orders WHERE id IN (... /* CANARY */)", Some("DELETE FROM orders WHERE id IN (... /* … */)")),
            ("SELECT id FROM orders LIMIT ?, ...", None),
            ("SELECT ?, ... FROM orders", None),
            ("SELECT SUBSTRING ( note , ?, ... ) , COALESCE ( note , ?, ...) FROM orders", None),
            ("SELECT id FROM orders LIMIT ?, ...CANARY", Some("…")),
            ("SELECT id FROM orders LIMIT ?, CANARY...", Some("…")),
            ("SELECT id FROM orders WHERE id IN (...CANARY)", Some("…")),
            ("SELECT id FROM orders WHERE id IN (CANARY...)", Some("…")),
            ("SELECT id FROM orders WHERE id = ... AND note = CANARY", Some("…")),
        ] {
            assert_eq!(assert_sql_clean(&engine, sql, &["CANARY"]), shown.unwrap_or(sql), "{engine:?}");
        }
        assert_eq!(assert_expr_clean(&engine, "state IN (...)", &[]), "state IN (...)", "{engine:?}");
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
fn a_shared_plan_and_deadlock_show_a_name_that_leaves_out_only_its_schema() {
    use culprit_model::deadlock::{Deadlock, DeadlockProcess, DeadlockResource, classify_in, redact_in};
    let source: crate::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../../fixtures/sqlite-demo.json")).unwrap();
    let mut plan = source.queries().iter().find_map(|query| query.plan.as_ref()).unwrap().portable().clone();
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        plan.engine = owner.id();
        let policy = crate::test_support::engine(&roster, &owner.id()).plan_policy();
        let mut share = |name: &str| {
            let process = DeadlockProcess { id: "p".into(), procedure: Some(name.into()), ..Default::default() };
            let resource = DeadlockResource {
                id: "r".into(),
                kind: "keylock".into(),
                object: Some(name.into()),
                index: None,
                holders: vec![],
                waiters: vec![],
            };
            let mut graph = Deadlock::new("pasted", None, vec![process], vec![resource]);
            classify_in(owner.spec(), &mut graph);
            redact_in(&mut graph, owner.spec());
            plan.root.facts.user_functions = vec![name.into()];
            plan.root.facts.table_missing = Some(name.into());
            let input = culprit_plans::insights::PlanInput::for_policy(&plan, policy).unwrap();
            let shared = culprit_plans::redact::portable(input);
            let wire = serde_json::to_string(&(&graph, &shared)).unwrap();
            let facts = shared.root.facts;
            let names = [
                graph.processes.remove(0).procedure,
                graph.resources.remove(0).object,
                facts.user_functions.into_iter().next(),
                facts.table_missing,
            ];
            (names, wire)
        };
        // SQLite can read a name in double quotes as a text.
        let quoted = |name: &str| match owner.id() == SQLITE {
            true => format!("[{name}]"),
            false => owner.grammar().quote_strict(name).unwrap(),
        };
        for name in
            ["sales..orders".into(), "server.sales..orders".into(), format!("{}..{}", quoted("sales"), quoted("a.b"))]
        {
            assert_eq!(share(&name).0, std::array::from_fn(|_| Some(name.clone())), "{:?}", owner.id());
        }
        for refused in [
            ".Alice",
            "..Alice",
            "Alice.",
            "Alice..",
            "Alice...orders",
            "Alice..dbo.orders",
            "\"\"..Alice",
            "sales..'Alice'",
            "sales..'Alice",
            "sales..\"Alice",
            "sales..`Alice",
            "sales..[Alice",
            "sales..4217",
            "sales..-4217",
            "sales..--Alice",
            "sales../*Alice*/orders",
            "sales.. Alice",
            "sales..orders Alice",
        ] {
            let (names, wire) = share(refused);
            assert_eq!(names, [None, None, None, None], "{:?} {refused}", owner.id());
            assert!(!wire.contains("Alice") && !wire.contains("4217"), "{:?} {refused}: {wire}", owner.id());
        }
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
