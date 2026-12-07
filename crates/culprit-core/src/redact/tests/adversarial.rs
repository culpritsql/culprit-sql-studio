//! Adversarial six-engine negative tests for SQL, prose, partition-bound, and plan-line redaction.

use crate::redact::{redact_prose_for_grammar, redact_sql_for_grammar};

fn assert_redacted_and_idempotent(
    engine: &crate::EngineId,
    grammar: &crate::dialect::GrammarProfile,
    sql: &str,
    canary: &str,
) {
    let once = redact_sql_for_grammar(sql, grammar);
    assert!(!once.contains(canary), "{engine:?} leaked {canary:?} from {sql:?} -> {once:?}");
    let twice = redact_sql_for_grammar(&once, grammar);
    assert_eq!(twice, once, "{engine:?} redaction was not idempotent on {sql:?}: {once:?} -> {twice:?}");
}

#[test]
fn contested_backslash_comment_never_leaks_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    let cases = [
        ("SELECT 'C:\\' -- 'CANARY_CONTESTED_DASH'", "CANARY_CONTESTED_DASH"),
        ("SELECT 'C:\\' -- ' CANARY_CONTESTED_SPACE", "CANARY_CONTESTED_SPACE"),
        ("SELECT 'C:\\' /* 'CANARY_CONTESTED_BLOCK' */", "CANARY_CONTESTED_BLOCK"),
        ("SELECT 'C:\\' # 'CANARY_CONTESTED_HASH'", "CANARY_CONTESTED_HASH"),
    ];
    for owner in roster.engines() {
        for (sql, canary) in cases {
            assert_redacted_and_idempotent(&owner.id(), owner.grammar(), sql, canary);
        }
    }
}

#[test]
fn mode_ambiguous_backslash_escapes_never_leak_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        // Divergent backslash-quote followed by another literal and comment (MySQL NO_BACKSLASH_ESCAPES, ClickHouse, PG/YB).
        assert_redacted_and_idempotent(&id, grammar, "SELECT 'a\\', ' CANARY_AMBIG_TAIL ' -- '", "CANARY_AMBIG_TAIL");
        // Engines that model Backslash::Escapes (PG/YB standard_conforming_strings=off, MySQL, ClickHouse)
        // must fail closed when a single-quoted literal is valid under both backslash modes or truncated mid-query.
        if grammar.modes.iter().any(|mode| mode.backslash == culprit_model::dialect::Backslash::Escapes) {
            assert_redacted_and_idempotent(&id, grammar, "SELECT 'b\\' CANARY_SCS_OFF \\' '", "CANARY_SCS_OFF");
            assert_redacted_and_idempotent(
                &id,
                grammar,
                "SELECT 'a\\' CANARY_TRUNC_BS ' AND x = ' truncated",
                "CANARY_TRUNC_BS",
            );
        }
        // Double-quoted backslash ambiguity on engines that can read double quotes as strings with escapes.
        if grammar.modes.iter().any(|mode| mode.double_quote == culprit_model::dialect::DoubleQuote::String) {
            assert_redacted_and_idempotent(&id, grammar, r#"SELECT "a\" 'CANARY_DQ_BS' \" ""#, "CANARY_DQ_BS");
            assert_redacted_and_idempotent(&id, grammar, r#"SELECT "a\", " CANARY_DQ_TAIL " -- ""#, "CANARY_DQ_TAIL");
        }
    }
}

#[test]
fn unterminated_quoted_identifiers_fail_closed_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        assert_redacted_and_idempotent(
            &id,
            grammar,
            r#"SELECT "unterminated WHERE pwd = 'CANARY_UNCLOSED_DQ' AND pin = 987654321"#,
            "CANARY_UNCLOSED_DQ",
        );
        assert_redacted_and_idempotent(
            &id,
            grammar,
            r#"SELECT "unterminated WHERE pwd = 'x' AND pin = 987654321"#,
            "987654321",
        );
        if grammar.accept_bracket_identifiers {
            assert_redacted_and_idempotent(
                &id,
                grammar,
                "SELECT [unterminated WHERE pwd = 'CANARY_UNCLOSED_BRACKET' AND pin = 987654321",
                "CANARY_UNCLOSED_BRACKET",
            );
            assert_redacted_and_idempotent(
                &id,
                grammar,
                "SELECT [unterminated WHERE pwd = 'x' AND pin = 987654321",
                "987654321",
            );
        }
        if grammar.accept_backtick_identifiers {
            assert_redacted_and_idempotent(
                &id,
                grammar,
                "SELECT `unterminated WHERE pwd = 'CANARY_UNCLOSED_BACKTICK' AND pin = 987654321",
                "CANARY_UNCLOSED_BACKTICK",
            );
            assert_redacted_and_idempotent(
                &id,
                grammar,
                "SELECT `unterminated WHERE pwd = 'x' AND pin = 987654321",
                "987654321",
            );
        }
    }
}

#[test]
fn modeled_double_quote_strings_are_redacted_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        let can_be_string =
            grammar.modes.iter().any(|mode| mode.double_quote == culprit_model::dialect::DoubleQuote::String);
        let sql = r#"SELECT * FROM users WHERE password = "CANARY_DQ_SECRET""#;
        let out = redact_sql_for_grammar(sql, grammar);
        let again = redact_sql_for_grammar(&out, grammar);
        assert_eq!(again, out, "{id:?} not idempotent");
        if can_be_string {
            assert!(!out.contains("CANARY_DQ_SECRET"), "{id:?} leaked double-quoted literal: {out:?}");
            let attach = redact_sql_for_grammar(r#"ATTACH "CANARY_ATTACH_DB.sqlite" AS ext"#, grammar);
            assert!(!attach.contains("CANARY_ATTACH_DB"), "{id:?} leaked double-quoted ATTACH path: {attach:?}");
            let prose = redact_prose_for_grammar(r#"Filter `WHERE password = "CANARY_PROSE_DQ"` failed."#, grammar);
            assert!(!prose.contains("CANARY_PROSE_DQ"), "{id:?} leaked double-quoted literal in prose: {prose:?}");
        } else {
            assert!(out.contains(r#""CANARY_DQ_SECRET""#), "{id:?} should keep identifier-only double quotes: {out:?}");
        }
    }
}

#[test]
fn executable_comments_never_flip_quote_parity_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        assert_redacted_and_idempotent(&id, grammar, "SELECT /*!50000 'CANARY_EXEC_BASIC' */", "CANARY_EXEC_BASIC");
        if grammar.executable_comments {
            for (sql, canary) in [
                ("SELECT /*!50000 'a */' , 'CANARY_EXEC_SQ' */", "CANARY_EXEC_SQ"),
                ("SELECT /*M!100300 'a */' , 'CANARY_EXEC_MARIADB' */", "CANARY_EXEC_MARIADB"),
                (r#"SELECT /*!50000 "a */" , "CANARY_EXEC_DQ" */"#, "CANARY_EXEC_DQ"),
                ("SELECT /*!50000 `a */` , 'CANARY_EXEC_BT' */", "CANARY_EXEC_BT"),
                ("SELECT /*!50000 -- */\n'CANARY_EXEC_DASH' */", "CANARY_EXEC_DASH"),
                ("SELECT /*!50000 # */\n'CANARY_EXEC_HASH' */", "CANARY_EXEC_HASH"),
                ("SELECT /*!50000 'unclosed */ SELECT 'CANARY_EXEC_UNCLOSED'", "CANARY_EXEC_UNCLOSED"),
            ] {
                assert_redacted_and_idempotent(&id, grammar, sql, canary);
            }
        }
    }
}

#[test]
fn text_plan_redaction_ignores_quoted_cost_markers_and_masks_continuation_numbers_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        for (plan, canary) in [
            ("Filter: ((note = '(cost=1)'::text) AND (secret = 'CANARY_TEXT_PLAN'::text))", "CANARY_TEXT_PLAN"),
            ("-> Filter: (o.note = '(cost=1)')  (cost=0.35 rows=1)", "(cost=1)"),
            (
                "Index Scan on orders  (cost=0.42..8.44 rows=1 width=4) AND secret = 'CANARY_TRAILING_SQL'",
                "CANARY_TRAILING_SQL",
            ),
            ("  Filter: (a = 1)\n  AND (ssn = 987654321)\n  AND (code = 'CANARY_MULTILINE')", "987654321"),
            ("  Filter: (a = 1)\n  AND (ssn = 987654321)\n  AND (code = 'CANARY_MULTILINE')", "CANARY_MULTILINE"),
            ("Planning Time: 0.2 ms 'CANARY_MEASURE_QUOTE'", "CANARY_MEASURE_QUOTE"),
        ] {
            let once = culprit_model::plan::redact_text_plan(plan, grammar);
            assert!(!once.contains(canary), "{id:?} text plan leaked {canary} in {once:?} (from {plan:?})");
            let twice = culprit_model::plan::redact_text_plan(&once, grammar);
            assert_eq!(once, twice, "{id:?} text plan redaction must be idempotent for {plan:?}");
        }
        let kept =
            culprit_model::plan::redact_text_plan("-> Filter: (o.note = '(cost=1)')  (cost=0.35 rows=1)", grammar);
        assert!(kept.ends_with("(cost=0.35 rows=1)"), "{id:?} should keep trailing figures: {kept:?}");
    }
}

#[test]
fn prose_code_span_masking_closes_all_five_scanner_divergences_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        for (prose, canary) in [
            ("`SELECT 1 -- '\nWHERE a = 'x\nCANARY_PROSE_DASH'`", "CANARY_PROSE_DASH"),
            ("`/* ' */ SELECT 'CANARY_PROSE_BLOCK'`", "CANARY_PROSE_BLOCK"),
            ("See `\"unclosed` and 'CANARY_PROSE_UNCLOSED_DQ'", "CANARY_PROSE_UNCLOSED_DQ"),
            ("See `[unclosed` and 'CANARY_PROSE_UNCLOSED_BR'", "CANARY_PROSE_UNCLOSED_BR"),
            ("`SELECT \"a`b\", 987654321`", "987654321"),
            (r"`col = E'C:\' AND tok = 'CANARY_PROSE_E_QUOTE'`", "CANARY_PROSE_E_QUOTE"),
        ] {
            let once = crate::redact::redact_prose_for_grammar(prose, grammar);
            assert!(!once.contains(canary), "{id:?} prose redaction leaked {canary} in {once:?} (from {prose:?})");
            let twice = crate::redact::redact_prose_for_grammar(&once, grammar);
            assert_eq!(once, twice, "{id:?} prose redaction must be idempotent for {prose:?}");
        }
        // `[a`b]` is a bracket-quoted identifier only on dialects that support bracket identifiers; on other
        // dialects the second backtick closes the Markdown code span before `987654321`.
        if grammar.accept_bracket_identifiers {
            let prose = "`SELECT [a`b], 987654321`";
            let once = crate::redact::redact_prose_for_grammar(prose, grammar);
            assert!(!once.contains("987654321"), "{id:?} prose redaction leaked 987654321 in {once:?}");
            let twice = crate::redact::redact_prose_for_grammar(&once, grammar);
            assert_eq!(once, twice, "{id:?} prose redaction must be idempotent for {prose:?}");
        }
    }
}

#[test]
fn partition_bound_redaction_respects_comments_and_exact_iso_dates_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        for (bound, canary) in [
            ("-- '2026-01-01\n'a\nCANARY_PART_SPLICE'", "CANARY_PART_SPLICE"),
            ("/* '2026-01-01 */ 'CANARY_PART_BLOCK'", "CANARY_PART_BLOCK"),
            ("FOR VALUES FROM (' 2026-10-01 ') TO ('2026-11-01\n')", "2026-10-01"),
            ("FOR VALUES FROM (' 2026-10-01 ') TO ('2026-11-01\n')", "2026-11-01"),
            ("FOR VALUES IN ('CANARY_TENANT_A', 'CANARY_TENANT_B')", "CANARY_TENANT_A"),
            ("FOR VALUES IN ('CANARY_TENANT_A', 'CANARY_TENANT_B')", "CANARY_TENANT_B"),
        ] {
            let once = culprit_model::sql::redact_partition_bound_for_grammar(bound, grammar);
            assert!(!once.contains(canary), "{id:?} partition bound leaked {canary} in {once:?} (from {bound:?})");
            let twice = culprit_model::sql::redact_partition_bound_for_grammar(&once, grammar);
            assert_eq!(once, twice, "{id:?} partition bound redaction must be idempotent for {bound:?}");
        }
        let exact = culprit_model::sql::redact_partition_bound_for_grammar(
            "FOR VALUES FROM ('2026-10-01') TO ('2026-11-01')",
            grammar,
        );
        assert_eq!(exact, "FOR VALUES FROM ('2026-10-01') TO ('2026-11-01')", "{id:?} should keep exact ISO dates");
    }
}

#[test]
fn numeric_separators_octal_hex_floats_money_and_glued_suffixes_redact_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        let sql = "SELECT 1_234_567, 0xDEAD_BEEF, 0b1010_0101, 0o755, 0x1Ap2, 1.5e-3, -42, $12.50, 123abc, 0o999";
        for canary in ["234_567", "BEEF", "0101", "755", "p2", "1.5", "42", "$12", "12.50", "123abc", "999"] {
            assert_redacted_and_idempotent(&id, grammar, sql, canary);
        }
        if grammar.dollar_quote != culprit_model::dialect::DollarQuote::Disabled {
            let params = crate::redact::redact_sql_for_grammar("SELECT $1 FROM t WHERE a = $2", grammar);
            assert_eq!(params, "SELECT $1 FROM t WHERE a = $2", "{id:?} must keep positional dollar markers");
        }
    }
}

#[test]
fn stale_hint_and_sized_type_state_never_leaks_numbers_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        for (sql, canary) in [
            ("SELECT col AS fast, 987654321", "987654321"),
            ("SELECT * FROM t OPTION (FAST 10), 111222, 333444", "111222"),
            ("SELECT * FROM t OPTION (FAST 10), 111222, 333444", "333444"),
            ("SELECT col AS varchar, (987654321)", "987654321"),
            ("SELECT char(83), interval(42, 10), time(123456), timestamp(1700000000)", "83"),
            ("SELECT char(83), interval(42, 10), time(123456), timestamp(1700000000)", "42"),
            ("SELECT char(83), interval(42, 10), time(123456), timestamp(1700000000)", "123456"),
            ("SELECT char(83), interval(42, 10), time(123456), timestamp(1700000000)", "1700000000"),
            ("SELECT CAST(x AS char(10 + 987654321))", "987654321"),
            ("SELECT CAST(x AS varchar(987654321))", "987654321"),
            (r#"SELECT "fast" 987654321"#, "987654321"),
        ] {
            assert_redacted_and_idempotent(&id, grammar, sql, canary);
        }
        assert_eq!(
            crate::redact::redact_sql_for_grammar("CAST(a AS decimal(12,2))", grammar),
            "CAST(a AS decimal(12,2))",
            "{id:?} should keep valid sized type in CAST"
        );
        assert_eq!(
            crate::redact::redact_sql_for_grammar("SELECT * FROM t OPTION (LOOP JOIN, MAXDOP 1)", grammar),
            "SELECT * FROM t OPTION (LOOP JOIN, MAXDOP 1)",
            "{id:?} should keep MAXDOP inside OPTION"
        );
    }
}

#[test]
fn optimizer_hint_comments_redact_values_and_require_exact_prefix_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        for (sql, canary) in [
            ("SELECT /*+ SET_VAR(init_connect=CANARY_HINT_VAL) */ 1", "CANARY_HINT_VAL"),
            ("SELECT /*+ MAX_EXECUTION_TIME(987654321) */ 1", "987654321"),
            ("SELECT /*  + ticket 987654321 CANARY_PADDED_HINT */ 1", "987654321"),
            ("SELECT /*  + ticket 987654321 CANARY_PADDED_HINT */ 1", "CANARY_PADDED_HINT"),
            ("SELECT /*+ ‘CANARY_UNICODE_HINT’ */ 1", "CANARY_UNICODE_HINT"),
        ] {
            assert_redacted_and_idempotent(&id, grammar, sql, canary);
        }
        assert_eq!(
            crate::redact::redact_sql_for_grammar("SELECT /*+ NO_INDEX(o) */ 1", grammar),
            "SELECT /*+ NO_INDEX(o) */ ?",
            "{id:?} should keep safe identifier-only optimizer hints"
        );
    }
}

#[test]
fn copy_stdin_and_setting_rhs_values_redact_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        for (sql, canary) in [
            ("COPY users FROM STDIN;\nalice\tCANARY_COPY_SECRET\n\\.", "CANARY_COPY_SECRET"),
            ("COPY users FROM STDIN;\nalice\tCANARY_COPY_SECRET\n\\.", "alice"),
            ("SET app.api_key = CANARY_SET_SECRET;", "CANARY_SET_SECRET"),
            ("SET LOCAL app.token TO CANARY_SET_TO;", "CANARY_SET_TO"),
            ("PRAGMA key = CANARY_PRAGMA_EQ;", "CANARY_PRAGMA_EQ"),
            ("PRAGMA key(CANARY_PRAGMA_CALL);", "CANARY_PRAGMA_CALL"),
            ("SELECT 1 SETTINGS log_comment = CANARY_CH_SETTING, max_threads = 4", "CANARY_CH_SETTING"),
        ] {
            assert_redacted_and_idempotent(&id, grammar, sql, canary);
        }
        assert_eq!(
            crate::redact::redact_sql_for_grammar("SELECT * FROM settings WHERE id = 1", grammar),
            "SELECT * FROM settings WHERE id = ?",
            "{id:?} must keep a table named settings"
        );
    }
}

#[test]
fn unquoted_uuids_hex_tokens_booleans_and_nulls_redact_with_disclosure_parity_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        let uuid_sql = "SELECT 550e8400-e29b-41d4-a716-446655440000";
        for part in ["550e8400", "e29b", "41d4", "a716", "446655440000"] {
            assert_redacted_and_idempotent(&id, grammar, uuid_sql, part);
        }
        assert_redacted_and_idempotent(&id, grammar, "SELECT deadbeef0123456789abcdef", "deadbeef");
        let val_sql = "INSERT INTO t VALUES (1, 'CANARY_VAL', true, false, null)";
        for lit in ["CANARY_VAL", "true", "false", "null"] {
            assert_redacted_and_idempotent(&id, grammar, val_sql, lit);
        }
        let disclosure = culprit_model::disclosure::SqlDisclosure::redacted(grammar);
        for sample in [
            uuid_sql,
            val_sql,
            r#"SELECT * FROM u WHERE pwd = "CANARY_DQ_PARITY""#,
            r"SELECT 'C:\' -- 'CANARY_BS_PARITY'",
            "SELECT * FROM t WHERE a IS NULL AND b = TRUE",
        ] {
            assert_eq!(
                disclosure.sql(sample).as_ref(),
                crate::redact::redact_sql_for_grammar(sample, grammar),
                "{id:?} SqlDisclosure::sql must match redact_sql_for_grammar on {sample:?}"
            );
        }
    }
}

#[test]
fn yugabyte_escape_string_continuation_matches_postgres_vertical_tab() {
    let roster = culprit_portable_roster::builtin_roster();
    let pg = roster.require(&crate::engine_ids::POSTGRES).unwrap().grammar();
    let yb = roster.require(&crate::engine_ids::YUGABYTE).unwrap().grammar();
    let sql = "SELECT E'a'\n\x0b'b\\' CANARY_YB_VTAB \\' '";
    let pg_out = crate::redact::redact_sql_for_grammar(sql, pg);
    let yb_out = crate::redact::redact_sql_for_grammar(sql, yb);
    assert!(!pg_out.contains("CANARY_YB_VTAB"), "postgres leaked: {pg_out:?}");
    assert!(!yb_out.contains("CANARY_YB_VTAB"), "yugabyte leaked: {yb_out:?}");
    assert_eq!(yb_out, pg_out);
}

#[test]
fn untrusted_sql_utf8_nul_deep_nesting_size_cap_and_missing_literal_families_fail_closed() {
    let roster = culprit_portable_roster::builtin_roster();
    let deep = format!("SELECT {}'CANARY_DEEP'{}", "(".repeat(4_000), ")".repeat(4_000));
    let oversize = "a".repeat(culprit_model::plan::MAX_PLAN_BYTES + 1);

    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        for (sql, canary) in [
            ("SELECT 'a\0CANARY_NUL_IN', \0 'CANARY_NUL_OUT'", "CANARY_NUL_IN"),
            ("SELECT 'a\0CANARY_NUL_IN', \0 'CANARY_NUL_OUT'", "CANARY_NUL_OUT"),
            (r"SELECT E'a\é', 'é''CANARY_UTF8', /*é CANARY_UTF8_CMT*/ 1", "CANARY_UTF8"),
            (r"SELECT E'a\é', 'é''CANARY_UTF8', /*é CANARY_UTF8_CMT*/ 1", "CANARY_UTF8_CMT"),
            ("SELECT N'CANARY_N', B'1010', X'DEAD', U&'CANARY_U' UESCAPE '!', _utf8mb4'CANARY_CHARSET'", "CANARY_N"),
            ("SELECT N'CANARY_N', B'1010', X'DEAD', U&'CANARY_U' UESCAPE '!', _utf8mb4'CANARY_CHARSET'", "CANARY_U"),
            (
                "SELECT N'CANARY_N', B'1010', X'DEAD', U&'CANARY_U' UESCAPE '!', _utf8mb4'CANARY_CHARSET'",
                "CANARY_CHARSET",
            ),
            ("SELECT 'a' 'CANARY_ADJ'", "CANARY_ADJ"),
            ("SELECT 1 -- CANARY_EOF_DASH", "CANARY_EOF_DASH"),
            ("CREATE USER u PASSWORD 'CANARY_PWD'", "CANARY_PWD"),
            ("ALTER LOGIN l WITH PASSWORD = 'CANARY_ALT' OLD_PASSWORD = 'CANARY_OLD'", "CANARY_ALT"),
            ("ALTER LOGIN l WITH PASSWORD = 'CANARY_ALT' OLD_PASSWORD = 'CANARY_OLD'", "CANARY_OLD"),
            ("SELECT * FROM OPENROWSET('p','Pwd=CANARY_OR','SELECT 1')", "CANARY_OR"),
            ("CREATE CREDENTIAL c WITH IDENTITY = 'u', SECRET = 'CANARY_CRED'", "CANARY_CRED"),
            ("BACKUP DATABASE d TO URL = 'https://CANARY_URL'", "CANARY_URL"),
            ("SELECT * FROM dblink('password=CANARY_DBLINK', 'SELECT 1')", "CANARY_DBLINK"),
            ("SELECT * FROM s3('https://CANARY_S3','CANARY_KEY','CANARY_SEC')", "CANARY_SEC"),
            (deep.as_str(), "CANARY_DEEP"),
        ] {
            assert_redacted_and_idempotent(&id, grammar, sql, canary);
        }
        if grammar.dollar_quote != culprit_model::dialect::DollarQuote::Disabled {
            assert_redacted_and_idempotent(
                &id,
                grammar,
                "SELECT $a$x $b$CANARY_NESTED_DOLLAR$b$ z$a$, $é$CANARY_UTF8_DOLLAR$é$",
                "CANARY_NESTED_DOLLAR",
            );
            assert_redacted_and_idempotent(
                &id,
                grammar,
                "SELECT $a$x $b$CANARY_NESTED_DOLLAR$b$ z$a$, $é$CANARY_UTF8_DOLLAR$é$",
                "CANARY_UTF8_DOLLAR",
            );
        }
        if grammar.dollar_quote == culprit_model::dialect::DollarQuote::AsciiWordTag {
            assert_redacted_and_idempotent(&id, grammar, "SELECT $1$CANARY_NUM_DOLLAR$1$", "CANARY_NUM_DOLLAR");
        }
        if grammar.hash_line_comment != culprit_model::dialect::HashLineComment::Disabled {
            assert_redacted_and_idempotent(&id, grammar, "SELECT 1 #CANARY_HASH", "CANARY_HASH");
        }
        if grammar.modes.iter().any(|mode| mode.double_quote == culprit_model::dialect::DoubleQuote::String) {
            assert_redacted_and_idempotent(&id, grammar, r#"ATTACH "CANARY_ATTACH.db" AS s"#, "CANARY_ATTACH");
        }
        assert_eq!(crate::redact::redact_sql_for_grammar(&oversize, grammar), "…", "{id:?} oversize SQL cap");
        assert_eq!(crate::redact::redact_prose_for_grammar(&oversize, grammar), "…", "{id:?} oversize prose cap");
        assert_eq!(
            culprit_model::sql::redact_partition_bound_for_grammar(&oversize, grammar),
            "…",
            "{id:?} oversize partition cap"
        );
    }
}

#[test]
fn prose_fences_outer_double_quotes_charset_prefixes_and_ansi_mode_never_leak() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        let models_dq_string =
            grammar.modes.iter().any(|m| m.double_quote == culprit_model::dialect::DoubleQuote::String);

        // 1. Double-backtick and triple-backtick Markdown code spans across all 6 engines.
        for fenced in [
            "Check ``SELECT * FROM t WHERE pin = 987654321 AND hex = 0xDEADBEEF AND ok = true AND tok = \"SECRET_FENCE_DQ\"`` done",
            "Check ```SELECT * FROM t WHERE pin = 987654321 AND hex = 0xDEADBEEF AND ok = true AND tok = \"SECRET_FENCE_DQ\"``` done",
            "Check ``SELECT `id` FROM `orders` WHERE pin = 987654321`` done",
            "Check ``SELECT * FROM t WHERE pin = 987654321 AND hex = 0xDEADBEEF",
        ] {
            let out = crate::redact::redact_prose_for_grammar(fenced, grammar);
            let twice = crate::redact::redact_prose_for_grammar(&out, grammar);
            assert_eq!(out, twice, "{id:?} prose fence must be idempotent: {fenced:?}");
            assert!(!out.contains("987654321"), "{id:?} prose fence leaked pin: {out:?}");
            assert!(!out.contains("DEADBEEF"), "{id:?} prose fence leaked hex: {out:?}");
            if fenced.contains("ok = true") {
                assert!(!out.contains("true"), "{id:?} prose fence leaked boolean: {out:?}");
            }
            if models_dq_string && fenced.contains("SECRET_FENCE_DQ") {
                assert!(!out.contains("SECRET_FENCE_DQ"), "{id:?} prose fence leaked double-quoted literal: {out:?}");
            }
        }

        // Backtick inside block comment inside single-backtick code span.
        let comment_bt = "Failed on `SELECT /* ` */ x FROM t WHERE ssn = 987654321` done";
        let comment_bt_out = crate::redact::redact_prose_for_grammar(comment_bt, grammar);
        assert!(!comment_bt_out.contains("987654321"), "{id:?} comment backtick leaked: {comment_bt_out:?}");

        // 2. Outer prose double-quoted strings on engines modeling DoubleQuote::String.
        if models_dq_string {
            for input in [r#"Deadlock on "SECRET_CANARY""#, r#"Deadlock on "SECRET_UNCLOSED"#] {
                let prose = crate::redact::redact_prose_for_grammar(input, grammar);
                let label = culprit_model::sql::redact_finding_label_for_grammar(input, grammar);
                assert!(!prose.contains("SECRET_"), "{id:?} outer prose leaked double-quoted literal: {prose:?}");
                assert!(!label.contains("SECRET_"), "{id:?} finding label leaked double-quoted literal: {label:?}");
                assert_eq!(
                    crate::redact::redact_prose_for_grammar(&prose, grammar),
                    prose,
                    "{id:?} outer prose double-quote must be idempotent"
                );
            }
        }

        // 3. Charset-prefixed and prefixed strings in outer prose across all 6 engines.
        for (input, canary) in [
            ("Error near _utf8mb4'SECRET_CANARY'", "SECRET_CANARY"),
            ("Error near _latin1'SECRET_LATIN'", "SECRET_LATIN"),
            ("Error near U&'SECRET_UNICODE'", "SECRET_UNICODE"),
            ("Error near N'SECRET_N'", "SECRET_N"),
            ("Error near E'SECRET_E'", "SECRET_E"),
            ("Error near X'DEADBEEF'", "DEADBEEF"),
        ] {
            let prose = crate::redact::redact_prose_for_grammar(input, grammar);
            let label = culprit_model::sql::redact_finding_label_for_grammar(input, grammar);
            assert!(!prose.contains(canary), "{id:?} outer prose leaked {canary}: {prose:?}");
            assert!(!label.contains(canary), "{id:?} finding label leaked {canary}: {label:?}");
            assert_eq!(
                crate::redact::redact_prose_for_grammar(&prose, grammar),
                prose,
                "{id:?} outer prose prefix must be idempotent"
            );
        }
        // Ordinary English apostrophes in outer prose stay untouched.
        let english = "Plan 7 isn't the table's fault; don't rebuild yet";
        assert_eq!(crate::redact::redact_prose_for_grammar(english, grammar), english, "{id:?}");

        // 4. Public ansi_quotes = true override must never weaken DoubleQuote::String masking.
        if models_dq_string {
            let sql_override =
                crate::redact::redact_sql_in_mode_for_grammar(r#"SELECT "SECRET_CANARY" FROM t"#, grammar, true);
            assert!(
                !sql_override.contains("SECRET_CANARY"),
                "{id:?} ansi_quotes=true override leaked double-quoted string: {sql_override:?}"
            );
            let prose_override =
                crate::redact::redact_prose_in_mode_for_grammar(r#"Deadlock on "SECRET_CANARY""#, grammar, true);
            assert!(
                !prose_override.contains("SECRET_CANARY"),
                "{id:?} prose ansi_quotes=true override leaked double-quoted string: {prose_override:?}"
            );
        }

        // 5. Partition-bound backslash & UTF-8 escape fail-closed cases.
        let part_bs = culprit_model::sql::redact_partition_bound_for_grammar(
            r"FOR VALUES FROM ('2026-01-01\') TO ('CANARY_PART')",
            grammar,
        );
        assert!(!part_bs.contains("CANARY_PART"), "{id:?} partition bound backslash leaked: {part_bs:?}");
        let part_utf8 = culprit_model::sql::redact_partition_bound_for_grammar(r"FOR VALUES FROM ('\é')", grammar);
        assert!(!part_utf8.contains('é'), "{id:?} partition bound utf8 escape leaked: {part_utf8:?}");
    }
}

#[test]
fn statement_state_machine_hints_ddl_option_dollars_settings_and_copy_never_leak() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();

        // 1. Optimizer hints: fail closed on SET_VAR expressions and unknown hint names.
        for sql in [
            "SELECT /*+ SET_VAR(x = -SECRET_CANARY) */ 1",
            "SELECT /*+ SET_VAR(x = (SECRET_CANARY)) */ 1",
            "SELECT /*+ SET_VAR(x = a.SECRET_CANARY) */ 1",
            "SELECT /*+ HINT(SECRET_CANARY) */ 1",
        ] {
            assert_redacted_and_idempotent(&id, grammar, sql, "SECRET_CANARY");
        }
        assert_eq!(
            crate::redact::redact_sql_for_grammar("SELECT /*+ NO_INDEX(o) */ 1", grammar),
            "SELECT /*+ NO_INDEX(o) */ ?",
            "{id:?} must keep allowlisted structural hint"
        );

        // 2. Sized types must leave DDL state at AS / SELECT.
        for sql in [
            "CREATE VIEW v AS SELECT char(83), interval(42, 10), varchar(54321)",
            "CREATE TABLE t AS SELECT char(83), interval(42, 10), varchar(54321)",
        ] {
            for canary in ["83", "42", "10", "54321"] {
                assert_redacted_and_idempotent(&id, grammar, sql, canary);
            }
        }
        assert_eq!(
            crate::redact::redact_sql_for_grammar("CREATE TABLE t (a varchar(50), b decimal(12,2))", grammar),
            "CREATE TABLE t (a varchar(50), b decimal(12,2))",
            "{id:?} must keep real DDL column sizes"
        );

        // 3. OPTION(...) requires clause context and bounded hint values.
        assert_redacted_and_idempotent(&id, grammar, "SELECT option(fast 9876543210123456)", "9876543210123456");
        assert_redacted_and_idempotent(&id, grammar, "SELECT option(fast 10)", "10");
        assert_redacted_and_idempotent(
            &id,
            grammar,
            "SELECT * FROM t OPTION (FAST 9876543210123456)",
            "9876543210123456",
        );
        assert_eq!(
            crate::redact::redact_sql_for_grammar("SELECT * FROM t WHERE id = 5 OPTION (MAXDOP 1, FAST 10)", grammar),
            "SELECT * FROM t WHERE id = ? OPTION (MAXDOP 1, FAST 10)",
            "{id:?} must keep bounded OPTION hint clause"
        );

        // 4. Dollar amounts vs bounded $N parameter markers.
        for (sql, canary) in [
            ("SELECT $987654321, $1,234.56, $0", "987654321"),
            ("SELECT $987654321, $1,234.56, $0", "234"),
            ("SELECT $987654321, $1,234.56, $0", "56"),
            ("SELECT $987654321, $1,234.56, $0", "$1"),
            ("SELECT $987654321, $1,234.56, $0", "$0"),
        ] {
            assert_redacted_and_idempotent(&id, grammar, sql, canary);
        }
        if grammar.dollar_quote != culprit_model::dialect::DollarQuote::Disabled {
            assert_eq!(
                crate::redact::redact_sql_for_grammar("SELECT $1, $2 FROM t WHERE a = $12", grammar),
                "SELECT $1, $2 FROM t WHERE a = $12",
                "{id:?} must keep bounded positional dollar markers"
            );
        }

        // 5. SET / PRAGMA / SETTINGS preserve value masking across unary signs and nested parens.
        for sql in [
            "SET app.token = -SECRET_CANARY",
            "SET app.token = (SECRET_CANARY)",
            "PRAGMA key((SECRET_CANARY))",
            "SELECT 1 SETTINGS log_comment = -SECRET_CANARY",
        ] {
            assert_redacted_and_idempotent(&id, grammar, sql, "SECRET_CANARY");
        }

        // 6. COPY ... FROM STDIN without semicolon cuts off at newline.
        let copy_no_semi = "COPY t FROM STDIN\nSECRET_ROW\t987654321\n\\.";
        assert_redacted_and_idempotent(&id, grammar, copy_no_semi, "SECRET_ROW");
        assert_redacted_and_idempotent(&id, grammar, copy_no_semi, "987654321");
    }
}

#[test]
fn resource_bounds_depth_cap_strip_cap_and_unambiguous_escape_prefix_hold() {
    let roster = culprit_portable_roster::builtin_roster();
    let deep_sql = format!("SELECT {}1{}", "(".repeat(1_000), ")".repeat(1_000));
    let deep_prose = format!("Query `{deep_sql}` done");

    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        assert_eq!(
            crate::redact::redact_sql_for_grammar(&deep_sql, grammar),
            "…",
            "{id:?} must fail closed when parenthesis nesting exceeds the cap"
        );
        let prose_out = crate::redact::redact_prose_for_grammar(&deep_prose, grammar);
        assert!(
            prose_out.contains('…') && !prose_out.contains("done"),
            "{id:?} prose code span must fail closed past depth cap: {prose_out:?}"
        );
    }

    let oversize_parts = "[db].[dbo].[orders].[col] ".repeat((culprit_model::sql::MAX_REDACT_INPUT_BYTES / 26) + 2);
    assert!(oversize_parts.len() > culprit_model::sql::MAX_REDACT_INPUT_BYTES);
    assert_eq!(culprit_model::sql::strip_database(&oversize_parts), "…");
    assert_eq!(culprit_model::sql::strip_parts(&oversize_parts, 2), "…");

    // Unambiguous E'...' must not roll back fail-closed truncation across earlier unambiguous identifiers.
    for id in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE] {
        let grammar = roster.require(&id).unwrap().grammar();
        let sql = r#"SELECT "orders"."esc" = E'can\'ary-pg-esc' AND "secret_dq_ident_pg'" = 987654321 AND "orders"."dir" = 'C:\' AND "orders"."tok" = 'CANARY_AFTER_DIR'"#;
        let out = crate::redact::redact_sql_for_grammar(sql, grammar);
        assert!(
            out.contains("secret_dq_ident_pg"),
            "{id:?} must keep unambiguous quoted identifier before 'C:\\': {out:?}"
        );
        for canary in ["ary-pg-esc", "987654321", "CANARY_AFTER_DIR"] {
            assert!(!out.contains(canary), "{id:?} leaked {canary}: {out:?}");
        }
    }
}
