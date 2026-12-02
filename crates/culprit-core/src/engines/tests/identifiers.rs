use crate::engines::pg_identifiers;
use crate::{Dialect, Engine, NewIndex, Online};

fn analyze(dialect: &dyn Dialect, schema: &str, table: &str) -> String {
    dialect.refresh_statistics(&dialect.qualified(&[schema, table])).unwrap()
}

#[test]
fn postgres_analyzes_reserved_names() {
    assert_eq!(analyze(Engine::Postgres.dialect(), "select", "order"), r#"ANALYZE "select"."order";"#);
}

#[test]
fn timescale_analyzes_reserved_names() {
    let dialect = Engine::Postgres.spec().table_dialect(Some("hypertable"));
    assert_eq!(analyze(dialect, "select", "order"), r#"ANALYZE "select"."order";"#);
}

#[test]
fn yugabyte_analyzes_reserved_names() {
    assert_eq!(analyze(Engine::Yugabyte.dialect(), "select", "order"), r#"ANALYZE "select"."order";"#);
}

#[test]
fn mssql_updates_statistics_on_reserved_names() {
    assert_eq!(analyze(Engine::Mssql.dialect(), "select", "order"), "UPDATE STATISTICS [select].[order];");
}

#[test]
fn mysql_and_mariadb_analyze_reserved_names() {
    assert_eq!(analyze(Engine::Mysql.dialect(), "select", "order"), "ANALYZE TABLE `select`.`order`;");
}

#[test]
fn clickhouse_qualifies_the_table_and_quotes_the_index() {
    assert_eq!(
        Engine::Clickhouse.dialect().drop_index("select", "order", "index"),
        "ALTER TABLE `select`.`order` DROP INDEX `index`;"
    );
}

#[test]
fn sqlite_qualifies_the_index_with_the_tables_schema() {
    let dialect = Engine::Sqlite.dialect();
    for (schema, table, expected) in [
        (
            "select",
            "order",
            r#"CREATE INDEX IF NOT EXISTS "select"."index"
    ON "order" ("from");"#,
        ),
        (
            r#"shop."east"#,
            "orders.old",
            r#"CREATE INDEX IF NOT EXISTS "shop.""east"."index"
    ON "orders.old" ("from");"#,
        ),
    ] {
        let sql = dialect.create_index(&NewIndex {
            target: &dialect.qualified(&[schema, table]),
            unique: false,
            name: "index",
            keys: &["from".into()],
            include: &[],
            filter: None,
            online: Online::No,
        });
        let expected = format!(
            "{expected}\n-- SQLite builds an index under the database's write lock: writers wait until it finishes."
        );
        assert_eq!(sql, Some(expected));
    }
}

// PostgreSQL 15–18, PostgreSQL column, both reserved classes, union of the four appendices.
// https://www.postgresql.org/docs/18/sql-keywords-appendix.html
const EXPECTED_POSTGRES: &str = "
all analyse analyze and any array as asc asymmetric authorization binary both case cast check collate
collation column concurrently constraint create cross current_catalog current_date current_role
current_schema current_time current_timestamp current_user default deferrable desc distinct do else end
except false fetch for foreign freeze from full grant group having ilike in initially inner intersect into
is isnull join lateral leading left like limit localtime localtimestamp natural not notnull null offset on
only or order outer overlaps placing primary references returning right select session_user similar some
symmetric system_user table tablesample then to trailing true union unique user using variadic verbose
when where window with";

// YSQL keyword table, both reserved classes, including NONCONCURRENTLY from the 2026.1.2.0 grammar.
// https://docs.yugabyte.com/stable/api/ysql/keywords/
// https://github.com/yugabyte/yugabyte-db/blob/v2026.1.2.0/src/postgres/src/include/parser/kwlist.h
const EXPECTED_YSQL: &str = "
all analyse analyze and any array as asc asymmetric authorization binary both case cast check collate
collation column concurrently constraint create cross current_catalog current_date current_role
current_schema current_time current_timestamp current_user default deferrable desc distinct do else end
except false fetch for foreign freeze from full grant group having ilike in initially inner intersect into
is isnull join lateral leading left like limit localtime localtimestamp natural nonconcurrently not
notnull null offset on only or order outer overlaps placing primary references returning right select
session_user similar some symmetric table tablesample then to trailing true union unique user using
variadic verbose when where window with";

fn check_reserved_words(dialect: &dyn Dialect, production: &[&str], expected: &str) {
    let words: Vec<_> = expected.split_ascii_whitespace().collect();
    assert_eq!(production, words);
    assert_eq!(words.len(), 101, "keyword count from the supported parser versions");
    assert!(words.windows(2).all(|pair| pair[0] < pair[1]), "expected sorted, unique keywords");
    for word in words {
        let quoted = dialect.quote(word);
        assert_eq!(quoted, format!(r#""{word}""#));
        assert_eq!(crate::sql::identifier_parts(&quoted).unwrap(), [word]);
        assert_eq!(analyze(dialect, word, word), format!("ANALYZE {quoted}.{quoted};"));
    }
}

#[test]
fn postgres_reserved_words_in_fixes_round_trip() {
    check_reserved_words(Engine::Postgres.dialect(), pg_identifiers::POSTGRES, EXPECTED_POSTGRES);
}

#[test]
fn timescale_reserved_words_in_fixes_round_trip() {
    check_reserved_words(
        Engine::Postgres.spec().table_dialect(Some("hypertable")),
        pg_identifiers::POSTGRES,
        EXPECTED_POSTGRES,
    );
}

#[test]
fn yugabyte_reserved_words_in_fixes_round_trip() {
    check_reserved_words(Engine::Yugabyte.dialect(), pg_identifiers::YSQL, EXPECTED_YSQL);
}

#[test]
fn postgres_and_ysql_reserve_different_words() {
    let postgres = Engine::Postgres.dialect();
    let ysql = Engine::Yugabyte.dialect();
    assert_eq!(analyze(postgres, "nonconcurrently", "system_user"), r#"ANALYZE nonconcurrently."system_user";"#);
    assert_eq!(analyze(ysql, "nonconcurrently", "system_user"), r#"ANALYZE "nonconcurrently".system_user;"#);
}

#[test]
fn ordinary_identifiers_keep_their_original_spelling_in_each_dialect() {
    for name in
        ["", "orders", "public", "order_items2", "_audit", "between", "bigint", "time", "index", "hash", "tablegroup"]
    {
        for engine in Engine::ALL {
            let expected = match engine {
                Engine::Postgres | Engine::Yugabyte => name.to_owned(),
                Engine::Clickhouse | Engine::Mysql => format!("`{name}`"),
                Engine::Mssql => format!("[{name}]"),
                Engine::Sqlite => format!(r#""{name}""#),
            };
            assert_eq!(engine.dialect().quote(name), expected, "{engine:?}");
        }
        assert_eq!(Engine::Postgres.spec().table_dialect(Some("hypertable")).quote(name), name);
    }
}

#[test]
fn catalog_identifiers_apply_the_syntax_case_policy() {
    for engine in Engine::ALL {
        let parts = engine.catalog_identifier_parts("Store.Orders").unwrap();
        assert_eq!(parts.len(), 2);
        let (expected, other, could_name_other) = match engine {
            Engine::Postgres | Engine::Yugabyte => ("orders", "Orders", false),
            Engine::Mysql | Engine::Mssql | Engine::Sqlite => ("Orders", "orders", true),
            Engine::Clickhouse => ("Orders", "orders", false),
        };
        assert!(parts[1].is_exact(expected), "{engine:?}");
        assert!(!parts[1].is_exact(other), "{engine:?}");
        assert_eq!(parts[1].could_name(other), could_name_other, "{engine:?}");
        let non_ascii = engine.catalog_identifier_parts("Ärenden").unwrap();
        assert_eq!(non_ascii[0].could_name("ärenden"), could_name_other, "{engine:?}");
    }
}

#[test]
fn catalog_identifiers_keep_dots_and_doubled_delimiters_inside_names() {
    for (engine, name, spelling) in [
        (Engine::Postgres, r#"shop."a.b""c""#, "a.b\"c"),
        (Engine::Yugabyte, r#"shop."a.b""c""#, "a.b\"c"),
        (Engine::Mysql, "shop.`a.b``c`", "a.b`c"),
        (Engine::Mssql, "shop.[a.b]]c]", "a.b]c"),
        (Engine::Sqlite, r#"shop."a.b""c""#, "a.b\"c"),
        (Engine::Clickhouse, "`shop`.`a.b`", "a.b"),
    ] {
        let parts = engine.catalog_identifier_parts(name).unwrap();
        assert_eq!(parts.len(), 2);
        assert!(parts[0].is_exact("shop"));
        assert!(parts[1].is_exact(spelling));
        assert!(engine.catalog_identifier_parts(&format!("{name}.")).is_none());
    }
    assert!(Engine::Postgres.catalog_identifier_parts("select").is_none());
    assert!(Engine::Postgres.catalog_identifier_parts(r#"public."orders"#).is_none());
    assert!(Engine::Postgres.catalog_identifier_parts(r#"public."orders"tail"#).is_none());
}

#[test]
fn reserved_statement_identifiers_are_known_only_for_the_postgres_grammars() {
    for engine in Engine::ALL {
        let spec = engine.spec();
        let postgres_grammar = matches!(engine, Engine::Postgres | Engine::Yugabyte);
        assert_eq!(spec.is_reserved_identifier("GrOuP"), postgres_grammar, "{engine:?}");
        assert!(!spec.is_reserved_identifier(r#""group""#), "{engine:?}");
        assert!(!spec.is_reserved_identifier("MixedName"), "{engine:?}");
    }
    assert!(Engine::Postgres.spec().is_reserved_identifier("system_user"));
    assert!(Engine::Yugabyte.spec().is_reserved_identifier("nonconcurrently"));
}
