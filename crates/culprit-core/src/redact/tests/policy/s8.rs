//! Rule S8 failing-first corpus: lock-step multi-mode scan, unterminated spans, and typed resource limits.

use super::{all_engines, assert_sql_clean, grammar_of};
use culprit_model::sql::{MAX_REDACT_INPUT_BYTES, MAX_REDACT_PAREN_DEPTH, MAX_REDACT_TOKENS};
use culprit_model::sql::{RedactLimit, redact_sql_checked, redact_sql_for_grammar};

#[test]
fn s8_mode_disagreement_unterminated_spans_and_limits() {
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MYSQL,
    ] {
        assert_eq!(assert_sql_clean(&engine, r"SELECT 'a\'b' AND x = 'SECRET'", &["SECRET"]), "SELECT …", "{engine:?}");
        assert_eq!(assert_sql_clean(&engine, r"SELECT 'a\' ; SELECT 'SECRET'", &["SECRET"]), "SELECT …", "{engine:?}");
    }

    // PG/YB: unambiguous E'...' + quoted identifier stay, withholding begins at `'C:\'`.
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        assert_eq!(
            assert_sql_clean(&engine, r#"SELECT E'can\'ary', "secret_dq_ident", 'C:\'"#, &["can", "ary", "C:"]),
            r#"SELECT '?', "secret_dq_ident", …"#,
            "{engine:?}"
        );
        // Round 39 Task 1.1 #14: E'a' /* c */\n 'b\' OR x = 'SECRET' must never leak SECRET.
        assert_sql_clean(&engine, "SELECT E'a' /* c */\n 'b\\' OR x = 'SECRET'", &["SECRET"]);
    }

    // MySQL: mode-divergent escaped double quote withholds from that span.
    assert_eq!(
        assert_sql_clean(&culprit_portable_roster::engine_ids::MYSQL, r#"SELECT "a\"b" FROM t"#, &["a", "FROM"]),
        "SELECT …"
    );

    // Unterminated quotes/comments withhold across all 6 engines.
    for engine in all_engines() {
        let grammar = grammar_of(&engine);
        assert_eq!(assert_sql_clean(&engine, "SELECT 'unterminated SECRET", &["SECRET"]), "SELECT …", "{engine:?}");
        assert_eq!(assert_sql_clean(&engine, r#"SELECT "unterminated SECRET"#, &["SECRET"]), "SELECT …", "{engine:?}");
        assert_eq!(assert_sql_clean(&engine, "SELECT /* unclosed SECRET", &["SECRET"]), "SELECT …", "{engine:?}");

        let oversize = "a".repeat(MAX_REDACT_INPUT_BYTES + 1);
        assert_eq!(redact_sql_checked(&oversize, grammar), Err(RedactLimit::InputTooLarge), "{engine:?}");
        assert_eq!(redact_sql_for_grammar(&oversize, grammar), "…", "{engine:?}");

        let deep =
            format!("SELECT {}1{}", "(".repeat(MAX_REDACT_PAREN_DEPTH + 1), ")".repeat(MAX_REDACT_PAREN_DEPTH + 1));
        assert_eq!(redact_sql_checked(&deep, grammar), Err(RedactLimit::NestingTooDeep), "{engine:?}");
        assert_eq!(redact_sql_for_grammar(&deep, grammar), "…", "{engine:?}");

        let many = format!("SELECT {}1", "a+".repeat(MAX_REDACT_TOKENS + 1));
        assert_eq!(redact_sql_checked(&many, grammar), Err(RedactLimit::TooManyTokens), "{engine:?}");
        assert_eq!(redact_sql_for_grammar(&many, grammar), "…", "{engine:?}");
    }

    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
    ] {
        assert_eq!(assert_sql_clean(&engine, "SELECT $$unclosed SECRET", &["SECRET"]), "SELECT …", "{engine:?}");
    }

    // Non-ASCII smart quotes and undeclared dollar/backtick delimiters withhold the rest of the statement.
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        assert_eq!(
            assert_sql_clean(&engine, "SELECT * FROM t WHERE name = \u{2018}Alice\u{2019}", &["Alice"]),
            "SELECT * FROM t WHERE name = …",
            "{engine:?}"
        );
    }
    for engine in [
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        assert_eq!(assert_sql_clean(&engine, "SELECT $$hello world$$", &["hello", "world"]), "SELECT …", "{engine:?}");
        assert_eq!(
            assert_sql_clean(&engine, "SELECT $tag$hello world$tag$", &["hello", "world"]),
            "SELECT …",
            "{engine:?}"
        );
        // R42a-H1: non-ASCII dollar-quote tags must withhold on engines without dollar-quote support.
        assert_eq!(
            assert_sql_clean(&engine, "SELECT $ä$ secret_val $ä$ FROM orders", &["secret_val"]),
            "SELECT …",
            "{engine:?}"
        );
    }
    // ClickHouse only accepts ASCII word dollar-quote tags, so non-ASCII `$ä$` must also withhold there.
    assert_eq!(
        assert_sql_clean(
            &culprit_portable_roster::engine_ids::CLICKHOUSE,
            "SELECT $ä$ secret_val $ä$ FROM orders",
            &["secret_val"]
        ),
        "SELECT …"
    );
    // PG/YB support non-ASCII dollar-quote tags as string literals (masked to `'?'`).
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        assert_eq!(
            assert_sql_clean(&engine, "SELECT $ä$ secret_val $ä$ FROM orders", &["secret_val"]),
            "SELECT '?' FROM orders",
            "{engine:?}"
        );
    }
    // Prose must also mask non-ASCII dollar-quoted spans across all 6 engines.
    for engine in all_engines() {
        super::assert_prose_clean(
            &engine,
            culprit_model::sql::ProseSource::Product,
            "Observed $ä$ secret_val $ä$ on table",
            &["secret_val"],
        );
    }
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MSSQL,
    ] {
        assert_eq!(assert_sql_clean(&engine, "SELECT `secret_val` FROM t", &["secret_val"]), "SELECT …", "{engine:?}");
    }
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        assert_eq!(
            assert_sql_clean(&engine, "EXPLAIN (ANALYZE true, FORMAT JSON) SELECT 1", &["true", "1"]),
            "EXPLAIN (ANALYZE ?, FORMAT JSON) SELECT ?",
            "{engine:?}"
        );
    }
}
