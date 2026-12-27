use crate as culprit_portable_roster;
use culprit_model::dialect::grammar::{Dialect, Online};
use culprit_model::{AdviceDisclosure, AdviceIndexKeys, AdviceRelation, NewIndexSpec, Profile};

fn analyze(spec: &Profile, dialect: &dyn Dialect, schema: &str, table: &str) -> String {
    let advice = dialect.refresh_statistics_advice(AdviceRelation::Qualified { schema, table }).unwrap();
    advice.render(AdviceDisclosure::Granted, dialect, spec.grammar()).unwrap()
}

#[test]
fn postgres_analyzes_reserved_names() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let spec = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec();
    assert_eq!(analyze(spec, spec.dialect(), "select", "order"), r#"ANALYZE "select"."order";"#);
}

#[test]
fn timescale_analyzes_reserved_names() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let spec = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec();
    assert_eq!(
        analyze(spec, spec.table_dialect(Some("hypertable")), "select", "order"),
        r#"ANALYZE "select"."order";"#
    );
}

#[test]
fn yugabyte_analyzes_reserved_names() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::YUGABYTE]).unwrap();
    let spec = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::YUGABYTE).spec();
    assert_eq!(analyze(spec, spec.dialect(), "select", "order"), r#"ANALYZE "select"."order";"#);
}

#[test]
fn mssql_updates_statistics_on_reserved_names() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let spec = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).spec();
    assert_eq!(analyze(spec, spec.dialect(), "select", "order"), "UPDATE STATISTICS [select].[order];");
}

#[test]
fn mysql_and_mariadb_analyze_reserved_names() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let spec = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).spec();
    assert_eq!(analyze(spec, spec.dialect(), "select", "order"), "ANALYZE TABLE `select`.`order`;");
}

#[test]
fn clickhouse_qualifies_the_table_and_quotes_the_index() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::CLICKHOUSE]).unwrap();
    let spec = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::CLICKHOUSE).spec();
    assert_eq!(
        super::granted_advice(spec, spec.dialect().drop_index_advice("select", "order", "index").as_ref()).as_deref(),
        Some("ALTER TABLE `select`.`order` DROP INDEX `index`;")
    );
}

#[test]
fn sqlite_qualifies_the_index_with_the_tables_schema() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
    let spec = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::SQLITE).spec();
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
        let sql = spec.dialect().create_index_advice(&NewIndexSpec {
            target: AdviceRelation::Qualified { schema, table },
            unique: false,
            name: "index",
            keys: AdviceIndexKeys::Catalog(&["from".into()]),
            include: &[],
            filter: None,
            online: Online::No,
            parts: &[],
        });
        let expected = format!(
            "{expected}\n-- SQLite builds an index under the database's write lock: writers wait until it finishes."
        );
        assert_eq!(super::granted_advice(spec, sql.as_ref()), Some(expected));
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

fn check_reserved_words(spec: &Profile, dialect: &dyn Dialect, production: &[&str], expected: &str) {
    let words: Vec<_> = expected.split_ascii_whitespace().collect();
    assert_eq!(production, words);
    assert_eq!(words.len(), 101, "keyword count from the supported parser versions");
    assert!(words.windows(2).all(|pair| pair[0] < pair[1]), "expected sorted, unique keywords");
    for word in words {
        let quoted = dialect.quote(word).unwrap();
        assert_eq!(quoted, format!(r#""{word}""#));
        assert_eq!(culprit_model::sql::lexer::identifier_parts(&quoted).unwrap(), [word]);
        assert_eq!(analyze(spec, dialect, word, word), format!("ANALYZE {quoted}.{quoted};"));
    }
}

#[test]
fn postgres_reserved_words_in_fixes_round_trip() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let spec = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec();
    check_reserved_words(spec, spec.dialect(), culprit_postgres_portable::RESERVED_IDENTIFIERS, EXPECTED_POSTGRES);
}

#[test]
fn timescale_reserved_words_in_fixes_round_trip() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let spec = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec();
    check_reserved_words(
        spec,
        spec.table_dialect(Some("hypertable")),
        culprit_postgres_portable::RESERVED_IDENTIFIERS,
        EXPECTED_POSTGRES,
    );
}

#[test]
fn yugabyte_reserved_words_in_fixes_round_trip() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::YUGABYTE]).unwrap();
    let spec = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::YUGABYTE).spec();
    check_reserved_words(spec, spec.dialect(), culprit_yugabyte_portable::RESERVED_IDENTIFIERS, EXPECTED_YSQL);
}

#[test]
fn postgres_and_ysql_reserve_different_words() {
    let roster = culprit_portable_roster::builtin_roster();
    let postgres = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).spec();
    let ysql = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::YUGABYTE).spec();
    assert_eq!(
        analyze(postgres, postgres.dialect(), "nonconcurrently", "system_user"),
        r#"ANALYZE nonconcurrently."system_user";"#
    );
    assert_eq!(
        analyze(ysql, ysql.dialect(), "nonconcurrently", "system_user"),
        r#"ANALYZE "nonconcurrently".system_user;"#
    );
}

#[test]
fn ordinary_identifiers_keep_their_original_spelling_in_each_dialect() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        assert_eq!(
            fixture_owner.spec().dialect().quote(""),
            Err(culprit_model::dialect::EmptyIdentifier),
            "{:?}",
            fixture_owner.id()
        );
    }
    for name in
        ["orders", "public", "order_items2", "_audit", "between", "bigint", "time", "index", "hash", "tablegroup"]
    {
        for fixture_owner in roster.engines() {
            let engine = fixture_owner.id();
            let expected = match engine {
                ref owner
                    if *owner == culprit_portable_roster::engine_ids::POSTGRES
                        || *owner == culprit_portable_roster::engine_ids::YUGABYTE =>
                {
                    name.to_owned()
                }
                ref owner
                    if *owner == culprit_portable_roster::engine_ids::CLICKHOUSE
                        || *owner == culprit_portable_roster::engine_ids::MYSQL =>
                {
                    format!("`{name}`")
                }
                ref owner if *owner == culprit_portable_roster::engine_ids::MSSQL => format!("[{name}]"),
                ref owner if *owner == culprit_portable_roster::engine_ids::SQLITE => format!(r#""{name}""#),
                _ => unreachable!("fixture owner outside the built-in roster"),
            };
            assert_eq!(fixture_owner.spec().dialect().quote(name).unwrap(), expected, "{engine:?}");
        }
        assert_eq!(
            super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES)
                .spec()
                .table_dialect(Some("hypertable"))
                .quote(name)
                .unwrap(),
            name
        );
    }
}

#[test]
fn catalog_identifiers_apply_the_syntax_case_policy() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let parts =
            culprit_model::dialect::catalog_identifier_parts_for_grammar(fixture_owner.grammar(), "Store.Orders")
                .unwrap();
        assert_eq!(parts.len(), 2);
        let (expected, other, could_name_other) = match engine {
            ref owner
                if *owner == culprit_portable_roster::engine_ids::POSTGRES
                    || *owner == culprit_portable_roster::engine_ids::YUGABYTE =>
            {
                ("orders", "Orders", false)
            }
            ref owner
                if *owner == culprit_portable_roster::engine_ids::MYSQL
                    || *owner == culprit_portable_roster::engine_ids::MSSQL
                    || *owner == culprit_portable_roster::engine_ids::SQLITE =>
            {
                ("Orders", "orders", true)
            }
            ref owner if *owner == culprit_portable_roster::engine_ids::CLICKHOUSE => ("Orders", "orders", false),
            _ => unreachable!("fixture owner outside the built-in roster"),
        };
        assert!(parts[1].is_exact(expected), "{engine:?}");
        assert!(!parts[1].is_exact(other), "{engine:?}");
        assert_eq!(parts[1].could_name(other), could_name_other, "{engine:?}");
        let non_ascii =
            culprit_model::dialect::catalog_identifier_parts_for_grammar(fixture_owner.grammar(), "Ärenden").unwrap();
        assert_eq!(non_ascii[0].could_name("ärenden"), could_name_other, "{engine:?}");
    }
}

#[test]
fn catalog_identifiers_keep_dots_and_doubled_delimiters_inside_names() {
    let roster = culprit_portable_roster::builtin_roster();
    let postgres_grammar = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar();
    for (engine, name, spelling) in [
        (culprit_portable_roster::engine_ids::POSTGRES, r#"shop."a.b""c""#, "a.b\"c"),
        (culprit_portable_roster::engine_ids::YUGABYTE, r#"shop."a.b""c""#, "a.b\"c"),
        (culprit_portable_roster::engine_ids::MYSQL, "shop.`a.b``c`", "a.b`c"),
        (culprit_portable_roster::engine_ids::MSSQL, "shop.[a.b]]c]", "a.b]c"),
        (culprit_portable_roster::engine_ids::SQLITE, r#"shop."a.b""c""#, "a.b\"c"),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "`shop`.`a.b`", "a.b"),
    ] {
        let parts = culprit_model::dialect::catalog_identifier_parts_for_grammar(
            super::fixture_engine(&roster, &engine).grammar(),
            name,
        )
        .unwrap();
        assert_eq!(parts.len(), 2);
        assert!(parts[0].is_exact("shop"));
        assert!(parts[1].is_exact(spelling));
        assert!(
            culprit_model::dialect::catalog_identifier_parts_for_grammar(
                super::fixture_engine(&roster, &engine).grammar(),
                &format!("{name}.")
            )
            .is_none()
        );
    }
    assert!(culprit_model::dialect::catalog_identifier_parts_for_grammar(postgres_grammar, "select").is_none());
    assert!(
        culprit_model::dialect::catalog_identifier_parts_for_grammar(postgres_grammar, r#"public."orders"#).is_none()
    );
    assert!(
        culprit_model::dialect::catalog_identifier_parts_for_grammar(postgres_grammar, r#"public."orders"tail"#)
            .is_none()
    );
}

#[test]
fn reserved_statement_identifiers_are_known_only_for_the_postgres_grammars() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let spec = fixture_owner.spec();
        let postgres_grammar = matches!(&engine, owner if *owner == culprit_portable_roster::engine_ids::POSTGRES || *owner == culprit_portable_roster::engine_ids::YUGABYTE);
        assert_eq!(spec.is_reserved_identifier("GrOuP"), postgres_grammar, "{engine:?}");
        assert!(!spec.is_reserved_identifier(r#""group""#), "{engine:?}");
        assert!(!spec.is_reserved_identifier("MixedName"), "{engine:?}");
    }
    assert!(
        super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES)
            .spec()
            .is_reserved_identifier("system_user")
    );
    assert!(
        super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::YUGABYTE)
            .spec()
            .is_reserved_identifier("nonconcurrently")
    );
}

/// Item A (queue B, 14:27): a plan name renders bare only when the engine's declared regular-identifier
/// grammar admits every character, the shared content predicate passes and it is no reserved word of that
/// grammar; everything else is strictly quoted.
fn render_plan_name(engine: &culprit_model::EngineId, name: &str) -> String {
    let roster = culprit_portable_roster::builtin_roster();
    culprit_model::plan::format_plan_ident_for_grammar(name, super::fixture_engine(&roster, engine).grammar())
}

#[test]
fn postgres_plan_names_follow_its_regular_identifier_grammar() {
    let pg = &culprit_portable_roster::engine_ids::POSTGRES;
    assert_eq!(render_plan_name(pg, "14_sensor_readings_pkey"), r#""14_sensor_readings_pkey""#);
    assert_eq!(render_plan_name(pg, "123"), r#""123""#);
    for numeric_or_digit_leading in ["0x1F", "0b101", "1e10", "123", "1st_orders"] {
        assert_eq!(render_plan_name(pg, numeric_or_digit_leading), format!("\"{numeric_or_digit_leading}\""));
    }
    assert_eq!(render_plan_name(pg, "orders"), "orders");
    assert_eq!(render_plan_name(pg, "_hyper_1_14_chunk"), "_hyper_1_14_chunk");
    assert_eq!(render_plan_name(pg, "a$b"), "a$b");
    assert_eq!(render_plan_name(pg, "$a"), r#""$a""#);
    assert_eq!(render_plan_name(pg, "@Rows"), r#""@Rows""#);
    assert_eq!(render_plan_name(pg, "#tmp"), "\"#tmp\"");
    assert_eq!(render_plan_name(pg, "##global"), "\"##global\"");
    assert_eq!(render_plan_name(pg, "group"), r#""group""#);
    assert_eq!(render_plan_name(pg, "GrOuP"), r#""GrOuP""#);
}

#[test]
fn yugabyte_plan_names_follow_its_regular_identifier_grammar() {
    let yb = &culprit_portable_roster::engine_ids::YUGABYTE;
    assert_eq!(render_plan_name(yb, "14_sensor_readings_pkey"), r#""14_sensor_readings_pkey""#);
    assert_eq!(render_plan_name(yb, "123"), r#""123""#);
    assert_eq!(render_plan_name(yb, "orders"), "orders");
    assert_eq!(render_plan_name(yb, "a$b"), "a$b");
    assert_eq!(render_plan_name(yb, "@Rows"), r#""@Rows""#);
    assert_eq!(render_plan_name(yb, "nonconcurrently"), r#""nonconcurrently""#);
}

#[test]
fn mysql_plan_names_follow_its_regular_identifier_grammar() {
    let my = &culprit_portable_roster::engine_ids::MYSQL;
    assert_eq!(render_plan_name(my, "14_sensor_readings_pkey"), "14_sensor_readings_pkey");
    assert_eq!(render_plan_name(my, "2026orders"), "2026orders");
    assert_eq!(render_plan_name(my, "123"), "`123`");
    // A name MySQL would lex as a numeric literal is never bare, letter or not.
    assert_eq!(render_plan_name(my, "0x1F"), "`0x1F`");
    assert_eq!(render_plan_name(my, "0b101"), "`0b101`");
    assert_eq!(render_plan_name(my, "1e10"), "`1e10`");
    assert_eq!(render_plan_name(my, "1st_orders"), "1st_orders");
    assert_eq!(render_plan_name(my, "orders"), "orders");
    assert_eq!(render_plan_name(my, "a$b"), "a$b");
    assert_eq!(render_plan_name(my, "@Rows"), "`@Rows`");
}

#[test]
fn clickhouse_plan_names_follow_its_regular_identifier_grammar() {
    let ch = &culprit_portable_roster::engine_ids::CLICKHOUSE;
    assert_eq!(render_plan_name(ch, "14_sensor_readings_pkey"), "`14_sensor_readings_pkey`");
    assert_eq!(render_plan_name(ch, "123"), "`123`");
    assert_eq!(render_plan_name(ch, "orders"), "orders");
    assert_eq!(render_plan_name(ch, "a$b"), "`a$b`");
    assert_eq!(render_plan_name(ch, "@Rows"), "`@Rows`");
}

#[test]
fn sqlite_plan_names_follow_its_regular_identifier_grammar() {
    let lite = &culprit_portable_roster::engine_ids::SQLITE;
    assert_eq!(render_plan_name(lite, "14_sensor_readings_pkey"), r#""14_sensor_readings_pkey""#);
    assert_eq!(render_plan_name(lite, "123"), r#""123""#);
    assert_eq!(render_plan_name(lite, "orders"), "orders");
    assert_eq!(render_plan_name(lite, "a$b"), "a$b");
    assert_eq!(render_plan_name(lite, "@Rows"), r#""@Rows""#);
}

#[test]
fn mssql_plan_names_follow_its_regular_identifier_grammar() {
    let ms = &culprit_portable_roster::engine_ids::MSSQL;
    assert_eq!(render_plan_name(ms, "14_sensor_readings_pkey"), "[14_sensor_readings_pkey]");
    assert_eq!(render_plan_name(ms, "123"), "[123]");
    assert_eq!(render_plan_name(ms, "orders"), "orders");
    assert_eq!(render_plan_name(ms, "@Rows"), "@Rows");
    assert_eq!(render_plan_name(ms, "#tmp"), "#tmp");
    assert_eq!(render_plan_name(ms, "##global"), "##global");
    assert_eq!(render_plan_name(ms, "a$b"), "a$b");
    assert_eq!(render_plan_name(ms, "$a"), "[$a]");
    assert_eq!(render_plan_name(ms, "@x; DROP TABLE t"), "[@x; DROP TABLE t]");
    assert_eq!(render_plan_name(ms, "PK]_Orders"), "[PK]]_Orders]");
}

#[test]
fn hostile_plan_names_stay_strictly_quoted_on_every_engine() {
    let roster = culprit_portable_roster::builtin_roster();
    let hostile = [
        "CANARY_SCHEMA'",
        "orders WHERE x = 'CANARY_REL'",
        "ix; CANARY_NAMES_IDX",
        "a; CANARY_NAMES_ALIAS",
        "parent WHERE s = 'CANARY_PARENT'",
        "bad; CANARY_HINT_REL",
        "bad; CANARY_HINT_EQ",
        "bad; CANARY_HINT_INEQ",
        "bad; CANARY_HINT_INC",
        "bad; CANARY_CHG_SCH",
        "s.on",
        "a.b",
        "PK]_Orders",
        r#"hrel|<img&`x](y"#,
        "x\"y",
        "my`idx",
        "alice@prod.internal",
        "123 orders",
        "public.123",
        "-987654321",
        r#"bad|<img&`x](y"#,
        "orders\u{202E}CANARY",
        "",
    ];
    for owner in roster.engines() {
        let grammar = owner.grammar();
        for name in hostile {
            if name.is_empty() {
                assert_eq!(grammar.quote_strict(name), Err(culprit_model::dialect::EmptyIdentifier));
                assert_eq!(culprit_model::plan::format_plan_ident_for_grammar(name, grammar), "…");
            } else {
                assert_eq!(
                    culprit_model::plan::format_plan_ident_for_grammar(name, grammar),
                    grammar.quote_strict(name).unwrap(),
                    "{:?} must strictly quote {name:?}",
                    owner.id()
                );
            }
        }
    }
}
