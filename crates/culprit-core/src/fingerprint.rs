//! Statement fingerprints: a statement with its literal values taken out, so runs of the same statement with different
//! values group together. One implementation for every source that sees statements as written rather than normalized
//! by the engine: MySQL's slow query log (matched to performance_schema digests), and query logs an application's
//! framework writes (`culprit-querylog`).
//!
//! Lexical scanning is shared with [`crate::sql::scanner`] so quoting, comments, dollar-quoted strings, and dialect
//! escapes agree across statement safety, redaction, and fingerprinting.

use crate::sql::scanner::{RawSpan, ScanOptions, scan_spans};

/// A statement's fingerprint (canonical tokens, for grouping and matching) and its display text (the statement as
/// written, with every literal replaced by `?`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub key: String,
    pub display: String,
}

pub fn fingerprint_for_grammar(sql: &str, grammar: &crate::dialect::GrammarProfile) -> Fingerprint {
    let mut tokens: Vec<String> = Vec::new();
    let mut display = String::with_capacity(sql.len());
    let space = |display: &mut String| {
        if !display.is_empty() && !display.ends_with(' ') {
            display.push(' ');
        }
    };
    let value = |tokens: &mut Vec<String>, display: &mut String| {
        tokens.push("?".into());
        display.push('?');
    };

    scan_spans(sql, ScanOptions::for_fingerprint(grammar), |span| {
        match span {
            RawSpan::Whitespace(_) => space(&mut display),
            RawSpan::LineComment { .. } | RawSpan::BlockComment { .. } | RawSpan::Semicolon => {}
            RawSpan::OpaqueText(_)
            | RawSpan::StringLiteral { .. }
            | RawSpan::DollarString { .. }
            | RawSpan::Placeholder(_)
            | RawSpan::Marker(_) => {
                value(&mut tokens, &mut display);
            }
            RawSpan::QuotedIdentifier { open, close, body, .. } => {
                tokens.push(body.to_lowercase());
                display.push(open);
                display.push_str(body);
                display.push(close);
            }
            RawSpan::Number(_) => {
                // `= -1` is one value, as `= 1` is: a sign right after an operator, a parenthesis, a comma, a keyword or
                // the start is the number's own. MySQL keeps it a token of its own, so a logged statement still matches
                // the digest it is compared with token for token.
                if grammar.fingerprint_fold_unary_sign && unary_sign(&tokens) {
                    tokens.pop();
                    let kept = display.trim_end().len();
                    display.truncate(kept);
                    display.pop();
                }
                value(&mut tokens, &mut display);
            }
            RawSpan::Word(word) => {
                let lower = word.to_lowercase();
                let canonical = match lower.as_str() {
                    "true" | "false" => "?".to_string(),
                    "character" => "char".to_string(),
                    // The MySQL digest names interval units by their internal names (SQL_TSI_DAY).
                    _ => {
                        if let Some(prefix) = grammar.fingerprint_interval_unit_prefix
                            && lower.starts_with(prefix)
                        {
                            lower.trim_start_matches(prefix).to_string()
                        } else {
                            lower
                        }
                    }
                };
                if canonical == "?" {
                    display.push('?');
                } else {
                    display.push_str(word);
                }
                tokens.push(canonical);
            }
            RawSpan::Punct(op) => {
                tokens.push(if op == "<>" { "!=".into() } else { op.to_string() });
                display.push_str(op);
            }
        }
        true
    });

    Fingerprint { key: collapse(tokens).join(" "), display: display.trim().to_string() }
}

/// Whether the last token is a `-` or `+` that signs the number after it rather than subtracting it: nothing that
/// could be a value (a name, a literal, a closing parenthesis) comes before it.
fn unary_sign(tokens: &[String]) -> bool {
    let [.., before, sign] = tokens else {
        return matches!(tokens, [s] if s == "-" || s == "+");
    };
    if sign != "-" && sign != "+" {
        return false;
    }
    const KEYWORDS: &[&str] = &[
        "select", "where", "and", "or", "not", "when", "then", "else", "case", "values", "in", "between", "by",
        "return", "returns", "limit", "offset", "top", "set", "on", "having", "like", "is", "as",
    ];
    let value_like = |t: &str| {
        t == "?"
            || t == ")"
            || t == "]"
            || t.chars().next().is_some_and(|c| c.is_alphanumeric() || "_\"`@#$:".contains(c))
    };
    KEYWORDS.contains(&before.as_str()) || !value_like(before)
}

/// Lists of values become `...` whatever their length (`IN (1, 2, 3)`, `IN (...)`, `?, ...`), and the MySQL digest's
/// `(unknown)` placeholder is a value.
fn collapse(tokens: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "("
            && tokens.get(i + 1).is_some_and(|t| t == "unknown")
            && tokens.get(i + 2).is_some_and(|t| t == ")")
        {
            out.push("?".into());
            i += 3;
            continue;
        }
        if tokens[i] == "?" || tokens[i] == "..." {
            let mut j = i + 1;
            let mut values = 1;
            while j + 1 < tokens.len() && tokens[j] == "," && (tokens[j + 1] == "?" || tokens[j + 1] == "...") {
                values += 1;
                j += 2;
            }
            if values > 1 || tokens[i] == "..." {
                out.push("...".into());
            } else {
                out.push("?".into());
            }
            i = j;
            continue;
        }
        out.push(tokens[i].clone());
        i += 1;
    }
    out
}

/// A short stable id for a fingerprint (FNV-1a, 64 bits, hex).
pub fn id(key: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in key.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_signed_number_is_one_value_and_subtraction_stays_subtraction() {
        let roster = culprit_portable_roster::builtin_roster();
        for engine in [
            crate::engine_ids::POSTGRES,
            crate::engine_ids::MSSQL,
            crate::engine_ids::SQLITE,
            crate::engine_ids::YUGABYTE,
        ] {
            let key = |sql: &str| {
                crate::fingerprint::fingerprint_for_grammar(
                    sql,
                    crate::test_support::engine(&roster, &engine).grammar(),
                )
                .key
            };
            assert_eq!(key("SELECT * FROM t WHERE n = -1"), key("SELECT * FROM t WHERE n = 5"), "{engine:?}");
            assert_eq!(key("SELECT -1"), key("SELECT 2"), "{engine:?}");
            assert_eq!(
                key("SELECT * FROM t WHERE n IN (-1, 2)"),
                key("SELECT * FROM t WHERE n IN (3, 4)"),
                "{engine:?}"
            );
            assert_eq!(key("UPDATE t SET n = n - 1"), key("UPDATE t SET n = n - 7"), "{engine:?}");
            assert_ne!(
                key("UPDATE t SET n = n - 1"),
                key("UPDATE t SET n = n + 1"),
                "{engine:?}: subtraction is not addition"
            );
            assert_eq!(key("SELECT @x - 1"), key("SELECT @x - 2"), "{engine:?}");
            assert_eq!(
                crate::fingerprint::fingerprint_for_grammar(
                    "SELECT * FROM t WHERE n = -1",
                    crate::test_support::engine(&roster, &engine).grammar()
                )
                .display,
                "SELECT * FROM t WHERE n = ?"
            );
        }
        let mysql = |sql: &str| {
            crate::fingerprint::fingerprint_for_grammar(
                sql,
                crate::test_support::engine(&roster, &crate::engine_ids::MYSQL).grammar(),
            )
            .key
        };
        assert_ne!(
            mysql("SELECT * FROM t WHERE n = -1"),
            mysql("SELECT * FROM t WHERE n = 1"),
            "MySQL keeps the digest's token"
        );
    }

    #[test]
    fn a_double_quoted_word_is_a_name_outside_mysql() {
        let roster = culprit_portable_roster::builtin_roster();
        let sqlite_grammar = crate::test_support::engine(&roster, &crate::engine_ids::SQLITE).grammar();
        let a = crate::fingerprint::fingerprint_for_grammar(
            r#"SELECT "products".* FROM "products" WHERE "products"."category_id" = 3 LIMIT 20"#,
            sqlite_grammar,
        );
        let b = crate::fingerprint::fingerprint_for_grammar(
            r#"SELECT "products".* FROM "products" WHERE "products"."category_id" = 9 LIMIT 20"#,
            sqlite_grammar,
        );
        assert_eq!(a.key, b.key);
        assert_eq!(a.display, r#"SELECT "products".* FROM "products" WHERE "products"."category_id" = ? LIMIT ?"#);
        // In MySQL the same quotes are strings.
        assert_eq!(
            crate::fingerprint::fingerprint_for_grammar(
                r#"SELECT "a""#,
                crate::test_support::engine(&roster, &crate::engine_ids::MYSQL).grammar()
            )
            .key,
            "select ?"
        );
    }

    #[test]
    fn placeholders_are_values() {
        let roster = culprit_portable_roster::builtin_roster();
        let key = |s: &str, e| {
            crate::fingerprint::fingerprint_for_grammar(s, crate::test_support::engine(&roster, &e).grammar()).key
        };
        assert_eq!(
            key("SELECT * FROM t WHERE a = ? AND b = ?2", crate::engine_ids::SQLITE),
            key("SELECT * FROM t WHERE a = 1 AND b = 'x'", crate::engine_ids::SQLITE)
        );
        assert_eq!(
            key("SELECT * FROM t WHERE a = :id", crate::engine_ids::SQLITE),
            key("SELECT * FROM t WHERE a = $id", crate::engine_ids::SQLITE)
        );
        assert_eq!(
            key("SELECT * FROM t WHERE a = $1", crate::engine_ids::POSTGRES),
            key("SELECT * FROM t WHERE a = 7", crate::engine_ids::POSTGRES)
        );
        // A cast is not a placeholder.
        assert!(key("SELECT a::text FROM t", crate::engine_ids::POSTGRES).contains(":: text"));
        assert_eq!(
            key("SELECT * FROM [t] WHERE id = @p0", crate::engine_ids::MSSQL),
            key("SELECT * FROM [t] WHERE id = 5", crate::engine_ids::MSSQL)
        );
        // SQL Server's temporary tables keep their #.
        assert!(key("SELECT * FROM #work", crate::engine_ids::MSSQL).contains("#work"));
    }

    #[test]
    fn mysql_fingerprints_normalize_native_interval_unit_prefixes() {
        let roster = culprit_portable_roster::builtin_roster();
        let mysql_grammar = crate::test_support::engine(&roster, &crate::engine_ids::MYSQL).grammar();
        let sql = "SELECT INTERVAL 3 SQL_TSI_DAY";
        assert_eq!(
            crate::fingerprint::fingerprint_for_grammar(sql, mysql_grammar).key,
            crate::fingerprint::fingerprint_for_grammar("SELECT INTERVAL 3 DAY", mysql_grammar).key
        );
        assert_eq!(
            crate::fingerprint::fingerprint_for_grammar(
                sql,
                crate::test_support::engine(&roster, &crate::engine_ids::POSTGRES).grammar()
            )
            .key,
            "select interval ? sql_tsi_day"
        );
    }

    #[test]
    fn lists_of_any_length_are_one_shape() {
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
        let key = |s: &str| {
            crate::fingerprint::fingerprint_for_grammar(
                s,
                crate::test_support::engine(&roster, &crate::engine_ids::SQLITE).grammar(),
            )
            .key
        };
        assert_eq!(key("SELECT * FROM t WHERE id IN (1, 2, 3)"), key("SELECT * FROM t WHERE id IN (?, ?)"));
    }

    #[test]
    fn dollar_quoted_strings_nested_comments_and_escaped_identifiers_are_normalized() {
        let roster = culprit_portable_roster::builtin_roster();
        let clickhouse_grammar = crate::test_support::engine(&roster, &crate::engine_ids::CLICKHOUSE).grammar();
        for engine in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE, crate::engine_ids::CLICKHOUSE] {
            let a = crate::fingerprint::fingerprint_for_grammar(
                "SELECT $$secret_alpha$$, $tag$secret beta$tag$ FROM \"my\"\"table\"",
                crate::test_support::engine(&roster, &engine).grammar(),
            );
            let b = crate::fingerprint::fingerprint_for_grammar(
                "SELECT 'other', $tag$different$tag$ FROM \"my\"\"table\"",
                crate::test_support::engine(&roster, &engine).grammar(),
            );
            assert_eq!(a.key, b.key, "{engine:?}");
            assert!(!a.key.contains("secret"), "{engine:?}");
            assert!(!a.display.contains("secret"), "{engine:?}");
            assert!(a.display.contains("\"my\"\"table\""), "{engine:?}");

            let nested = crate::fingerprint::fingerprint_for_grammar(
                "SELECT /* outer /* inner */ still_comment_canary */ a FROM t",
                crate::test_support::engine(&roster, &engine).grammar(),
            );
            assert!(!nested.key.contains("still_comment_canary"), "{engine:?}");
            assert!(!nested.display.contains("still_comment_canary"), "{engine:?}");
        }
        // ClickHouse allows backslash-escaped backticks inside delimited identifiers.
        let ch_a = crate::fingerprint::fingerprint_for_grammar(
            r"SELECT `col\`SELECT 'secret'` FROM t WHERE x = 'alpha'",
            clickhouse_grammar,
        );
        let ch_b = crate::fingerprint::fingerprint_for_grammar(
            r"SELECT `col\`SELECT 'secret'` FROM t WHERE x = 'beta'",
            clickhouse_grammar,
        );
        assert_eq!(ch_a.key, ch_b.key);
        assert!(!ch_a.key.contains("alpha") && !ch_a.display.contains("alpha"));
        assert!(ch_a.display.contains(r"`col\`SELECT 'secret'`"));

        let cr = crate::fingerprint::fingerprint_for_grammar(
            "SELECT a FROM t -- comment\rWHERE id = 42",
            crate::test_support::engine(&roster, &crate::engine_ids::POSTGRES).grammar(),
        );
        assert_eq!(cr.key, "select a from t where id = ?");
    }

    #[test]
    fn fuzz_fingerprint_never_panics_or_leaks_planted_literals() {
        let roster = culprit_portable_roster::builtin_roster();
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
                let fp = crate::fingerprint::fingerprint_for_grammar(&sql, fixture_owner.grammar());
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
            for dollar_engine in
                [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE, crate::engine_ids::CLICKHOUSE]
            {
                let dollar_sql = format!(
                    "{sql} WHERE payload = $tag$PLANTED_DOLLAR_CANARY$tag$ AND body =$$PLANTED_DOLLAR2$$ AND x = 'it\\'s' AND y = 'PLANTED_DOLLAR3'"
                );
                let fp = crate::fingerprint::fingerprint_for_grammar(
                    &dollar_sql,
                    crate::test_support::engine(&roster, &dollar_engine).grammar(),
                );
                assert!(!fp.key.contains("planted_dollar"), "{dollar_engine:?}");
                assert!(!fp.display.contains("PLANTED_DOLLAR"), "{dollar_engine:?}");
            }
            let my_fp = crate::fingerprint::fingerprint_for_grammar(
                "SELECT 'C:\\path\\', ' PLANTED_MYSQL_NO_BS'",
                crate::test_support::engine(&roster, &crate::engine_ids::MYSQL).grammar(),
            );
            assert!(!my_fp.key.contains("planted_mysql_no_bs"));
            assert!(!my_fp.display.contains("PLANTED_MYSQL_NO_BS"));
        }
    }
}
