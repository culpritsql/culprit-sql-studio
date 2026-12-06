//! Multi-engine SQL fingerprint grammar coverage moved out of Core with Cut 11.

use culprit_model::EngineId;
use culprit_model::sql::fingerprint::fingerprint_for_grammar;

use crate::{builtin_roster, builtin_subset};

const CLICKHOUSE: EngineId = EngineId::from_static("clickhouse");
const MSSQL: EngineId = EngineId::from_static("mssql");
const MYSQL: EngineId = EngineId::from_static("mysql");
const POSTGRES: EngineId = EngineId::from_static("postgres");
const SQLITE: EngineId = EngineId::from_static("sqlite");
const YUGABYTE: EngineId = EngineId::from_static("yugabyte");

#[test]
fn a_signed_number_is_one_value_and_subtraction_stays_subtraction() {
    let roster = builtin_roster();
    for engine in [POSTGRES, MSSQL, SQLITE, YUGABYTE] {
        let key = |sql: &str| fingerprint_for_grammar(sql, roster.require(&engine).unwrap().grammar()).key;
        assert_eq!(key("SELECT * FROM t WHERE n = -1"), key("SELECT * FROM t WHERE n = 5"), "{engine:?}");
        assert_eq!(key("SELECT -1"), key("SELECT 2"), "{engine:?}");
        assert_eq!(key("SELECT * FROM t WHERE n IN (-1, 2)"), key("SELECT * FROM t WHERE n IN (3, 4)"), "{engine:?}");
        assert_eq!(key("UPDATE t SET n = n - 1"), key("UPDATE t SET n = n - 7"), "{engine:?}");
        assert_ne!(
            key("UPDATE t SET n = n - 1"),
            key("UPDATE t SET n = n + 1"),
            "{engine:?}: subtraction is not addition"
        );
        assert_eq!(key("SELECT @x - 1"), key("SELECT @x - 2"), "{engine:?}");
        assert_eq!(
            fingerprint_for_grammar("SELECT * FROM t WHERE n = -1", roster.require(&engine).unwrap().grammar()).display,
            "SELECT * FROM t WHERE n = ?"
        );
    }
    let mysql = |sql: &str| fingerprint_for_grammar(sql, roster.require(&MYSQL).unwrap().grammar()).key;
    assert_ne!(
        mysql("SELECT * FROM t WHERE n = -1"),
        mysql("SELECT * FROM t WHERE n = 1"),
        "MySQL keeps the digest's token"
    );
}

#[test]
fn a_double_quoted_word_is_a_name_outside_mysql() {
    let roster = builtin_roster();
    let sqlite_grammar = roster.require(&SQLITE).unwrap().grammar();
    let a = fingerprint_for_grammar(
        r#"SELECT "products".* FROM "products" WHERE "products"."category_id" = 3 LIMIT 20"#,
        sqlite_grammar,
    );
    let b = fingerprint_for_grammar(
        r#"SELECT "products".* FROM "products" WHERE "products"."category_id" = 9 LIMIT 20"#,
        sqlite_grammar,
    );
    assert_eq!(a.key, b.key);
    assert_eq!(a.display, r#"SELECT "products".* FROM "products" WHERE "products"."category_id" = ? LIMIT ?"#);
    // In MySQL the same quotes are strings.
    assert_eq!(fingerprint_for_grammar(r#"SELECT "a""#, roster.require(&MYSQL).unwrap().grammar()).key, "select ?");
}

#[test]
fn placeholders_are_values() {
    let roster = builtin_roster();
    let key = |s: &str, e: EngineId| fingerprint_for_grammar(s, roster.require(&e).unwrap().grammar()).key;
    assert_eq!(
        key("SELECT * FROM t WHERE a = ? AND b = ?2", SQLITE),
        key("SELECT * FROM t WHERE a = 1 AND b = 'x'", SQLITE)
    );
    assert_eq!(key("SELECT * FROM t WHERE a = :id", SQLITE), key("SELECT * FROM t WHERE a = $id", SQLITE));
    assert_eq!(key("SELECT * FROM t WHERE a = $1", POSTGRES), key("SELECT * FROM t WHERE a = 7", POSTGRES));
    // A cast is not a placeholder.
    assert!(key("SELECT a::text FROM t", POSTGRES).contains(":: text"));
    assert_eq!(key("SELECT * FROM [t] WHERE id = @p0", MSSQL), key("SELECT * FROM [t] WHERE id = 5", MSSQL));
    // SQL Server's temporary tables keep their #.
    assert!(key("SELECT * FROM #work", MSSQL).contains("#work"));
}

#[test]
fn mysql_fingerprints_normalize_native_interval_unit_prefixes() {
    let roster = builtin_roster();
    let mysql_grammar = roster.require(&MYSQL).unwrap().grammar();
    let sql = "SELECT INTERVAL 3 SQL_TSI_DAY";
    assert_eq!(
        fingerprint_for_grammar(sql, mysql_grammar).key,
        fingerprint_for_grammar("SELECT INTERVAL 3 DAY", mysql_grammar).key
    );
    assert_eq!(
        fingerprint_for_grammar(sql, roster.require(&POSTGRES).unwrap().grammar()).key,
        "select interval ? sql_tsi_day"
    );
}

#[test]
fn lists_of_any_length_are_one_shape() {
    let roster = builtin_subset(&[SQLITE]).unwrap();
    let key = |s: &str| fingerprint_for_grammar(s, roster.require(&SQLITE).unwrap().grammar()).key;
    assert_eq!(key("SELECT * FROM t WHERE id IN (1, 2, 3)"), key("SELECT * FROM t WHERE id IN (?, ?)"));
}

#[test]
fn dollar_quoted_strings_nested_comments_and_escaped_identifiers_are_normalized() {
    let roster = builtin_roster();
    let clickhouse_grammar = roster.require(&CLICKHOUSE).unwrap().grammar();
    for engine in [POSTGRES, YUGABYTE, CLICKHOUSE] {
        let a = fingerprint_for_grammar(
            "SELECT $$secret_alpha$$, $tag$secret beta$tag$ FROM \"my\"\"table\"",
            roster.require(&engine).unwrap().grammar(),
        );
        let b = fingerprint_for_grammar(
            "SELECT 'other', $tag$different$tag$ FROM \"my\"\"table\"",
            roster.require(&engine).unwrap().grammar(),
        );
        assert_eq!(a.key, b.key, "{engine:?}");
        assert!(!a.key.contains("secret"), "{engine:?}");
        assert!(!a.display.contains("secret"), "{engine:?}");
        assert!(a.display.contains("\"my\"\"table\""), "{engine:?}");

        let nested = fingerprint_for_grammar(
            "SELECT /* outer /* inner */ still_comment_canary */ a FROM t",
            roster.require(&engine).unwrap().grammar(),
        );
        assert!(!nested.key.contains("still_comment_canary"), "{engine:?}");
        assert!(!nested.display.contains("still_comment_canary"), "{engine:?}");
    }
    // ClickHouse allows backslash-escaped backticks inside delimited identifiers.
    let ch_a = fingerprint_for_grammar(r"SELECT `col\`SELECT 'secret'` FROM t WHERE x = 'alpha'", clickhouse_grammar);
    let ch_b = fingerprint_for_grammar(r"SELECT `col\`SELECT 'secret'` FROM t WHERE x = 'beta'", clickhouse_grammar);
    assert_eq!(ch_a.key, ch_b.key);
    assert!(!ch_a.key.contains("alpha") && !ch_a.display.contains("alpha"));
    assert!(ch_a.display.contains(r"`col\`SELECT 'secret'`"));

    let cr = fingerprint_for_grammar(
        "SELECT a FROM t -- comment\rWHERE id = 42",
        roster.require(&POSTGRES).unwrap().grammar(),
    );
    assert_eq!(cr.key, "select a from t where id = ?");
}

#[test]
fn fuzz_fingerprint_never_panics_or_leaks_planted_literals() {
    let roster = builtin_roster();
    const TOKENS: &[&str] = &[
        "SELECT",
        "FROM",
        "WHERE",
        "orders",
        "AND",
        "IN",
        "(",
        ")",
        ",",
        " ",
        "\n",
        "\r",
        "'PLANTED_STR_CANARY'",
        "N'PLANTED_NSTR_CANARY'",
        "'escaped '' PLANTED_ESC_CANARY'",
        "-- PLANTED_COMMENT_CANARY\n",
        "-- PLANTED_CR_COMMENT_CANARY\r",
        "/* PLANTED_BLOCK_CANARY */",
        "987654321",
        "0xdeadbeef",
        "\"quoted\"\"ident\"",
        "[bracket]]ident]",
        "`backtick``ident`",
        "café",
        "日本語",
    ];
    let mut state = 0x243f_6a88_85a3_08d3_u64;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for _ in 0..300 {
        let len = (next_u64() as usize % 14) + 2;
        let mut sql = String::new();
        for _ in 0..len {
            let idx = next_u64() as usize % TOKENS.len();
            sql.push_str(TOKENS[idx]);
            sql.push(' ');
        }
        for fixture_owner in roster.engines() {
            let engine = fixture_owner.id();
            let fp = fingerprint_for_grammar(&sql, fixture_owner.grammar());
            for canary in [
                "PLANTED_STR_CANARY",
                "PLANTED_NSTR_CANARY",
                "PLANTED_ESC_CANARY",
                "PLANTED_COMMENT_CANARY",
                "PLANTED_CR_COMMENT_CANARY",
                "PLANTED_BLOCK_CANARY",
                "987654321",
                "deadbeef",
            ] {
                assert!(!fp.key.contains(&canary.to_lowercase()), "{engine:?} leaked {canary} in key: {sql:?}");
                assert!(!fp.display.contains(canary), "{engine:?} leaked {canary} in display: {sql:?}");
            }
        }
        for dollar_engine in [POSTGRES, YUGABYTE, CLICKHOUSE] {
            let dollar_sql = format!(
                "{sql} WHERE payload = $tag$PLANTED_DOLLAR_CANARY$tag$ AND body =$$PLANTED_DOLLAR2$$ AND x = 'it\\'s' AND y = 'PLANTED_DOLLAR3'"
            );
            let fp = fingerprint_for_grammar(&dollar_sql, roster.require(&dollar_engine).unwrap().grammar());
            assert!(!fp.key.contains("planted_dollar"), "{dollar_engine:?}");
            assert!(!fp.display.contains("PLANTED_DOLLAR"), "{dollar_engine:?}");
        }
        let my_fp = fingerprint_for_grammar(
            "SELECT 'C:\\path\\', ' PLANTED_MYSQL_NO_BS'",
            roster.require(&MYSQL).unwrap().grammar(),
        );
        assert!(!my_fp.key.contains("planted_mysql_no_bs"));
        assert!(!my_fp.display.contains("PLANTED_MYSQL_NO_BS"));
    }
}
