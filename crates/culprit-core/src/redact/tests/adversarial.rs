//! Adversarial six-engine negative tests for SQL, prose, partition-bound, and plan-line redaction.

use crate::redact::{ProseSource, redact_prose_for_grammar, redact_sql_for_grammar};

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
        let sql = r#"SELECT * FROM users WHERE label = "CANARY_DQ_SECRET""#;
        let out = redact_sql_for_grammar(sql, grammar);
        let again = redact_sql_for_grammar(&out, grammar);
        assert_eq!(again, out, "{id:?} not idempotent");
        let password = r#"SELECT * FROM users WHERE password = "CANARY_DQ_SECRET""#;
        let cut = redact_sql_for_grammar(password, grammar);
        assert_eq!(cut, "SELECT * FROM users WHERE …", "{id:?} password clause must be cut: {cut:?}");
        assert!(!cut.contains("CANARY_DQ_SECRET"), "{id:?} password clause leaked: {cut:?}");
        assert_eq!(redact_sql_for_grammar(&cut, grammar), cut, "{id:?} password cut must be idempotent");
        if can_be_string {
            assert!(!out.contains("CANARY_DQ_SECRET"), "{id:?} leaked double-quoted literal: {out:?}");
            let attach = redact_sql_for_grammar(r#"ATTACH "CANARY_ATTACH_DB.sqlite" AS ext"#, grammar);
            assert!(!attach.contains("CANARY_ATTACH_DB"), "{id:?} leaked double-quoted ATTACH path: {attach:?}");
            let prose = redact_prose_for_grammar(
                r#"Filter `WHERE password = "CANARY_PROSE_DQ"` failed."#,
                grammar,
                ProseSource::Product,
            );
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
            let once = crate::redact::redact_prose_for_grammar(prose, grammar, ProseSource::Product);
            assert!(!once.contains(canary), "{id:?} prose redaction leaked {canary} in {once:?} (from {prose:?})");
            let twice = crate::redact::redact_prose_for_grammar(&once, grammar, ProseSource::Product);
            assert_eq!(once, twice, "{id:?} prose redaction must be idempotent for {prose:?}");
        }
        // `[a`b]` is a bracket-quoted identifier only on dialects that support bracket identifiers; on other
        // dialects the second backtick closes the Markdown code span before `987654321`.
        if grammar.accept_bracket_identifiers {
            let prose = "`SELECT [a`b], 987654321`";
            let once = crate::redact::redact_prose_for_grammar(prose, grammar, ProseSource::Product);
            assert!(!once.contains("987654321"), "{id:?} prose redaction leaked 987654321 in {once:?}");
            let twice = crate::redact::redact_prose_for_grammar(&once, grammar, ProseSource::Product);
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
        assert_eq!(exact, "FOR VALUES FROM ('?') TO ('?')", "{id:?} partition bounds must keep no dates");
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
            crate::redact::redact_expression_for_grammar("CAST(a AS decimal(12,2))", grammar),
            "CAST(a AS decimal(?,?))",
            "{id:?} expression entry masks a sized type"
        );
        assert_eq!(
            crate::redact::redact_sql_for_grammar("CAST(a AS decimal(12,2))", grammar),
            "…",
            "{id:?} a bare sized cast is not a statement"
        );
        let option = if grammar
            .redact_cut_clauses
            .iter()
            .any(|clause| clause.words.iter().any(|word| word.eq_ignore_ascii_case("OPTION")))
        {
            "SELECT * FROM t …"
        } else {
            "SELECT * FROM t OPTION (LOOP JOIN, MAXDOP ?)"
        };
        assert_eq!(
            crate::redact::redact_sql_for_grammar("SELECT * FROM t OPTION (LOOP JOIN, MAXDOP 1)", grammar),
            option,
            "{id:?} OPTION cut follows the grammar"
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
            "SELECT /* … */ ?",
            "{id:?} comments are masked"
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
        ] {
            assert_redacted_and_idempotent(&id, grammar, sql, canary);
        }
        let settings = "SELECT 1 SETTINGS log_comment = CANARY_CH_SETTING, max_threads = 4";
        if grammar
            .redact_cut_clauses
            .iter()
            .any(|clause| clause.words.iter().any(|word| word.eq_ignore_ascii_case("SETTINGS")))
        {
            assert_redacted_and_idempotent(&id, grammar, settings, "CANARY_CH_SETTING");
        }
        let unknown_owner = redact_sql_for_grammar(settings, grammar);
        assert!(
            !unknown_owner.contains("CANARY_CH_SETTING"),
            "{id:?} settings canary on every admitted grammar: {unknown_owner:?}"
        );
        assert_eq!(redact_sql_for_grammar(&unknown_owner, grammar), unknown_owner);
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
        let disclosure = culprit_model::disclosure::SqlDisclosure::redacted(owner);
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
        assert_eq!(
            crate::redact::redact_prose_for_grammar(&oversize, grammar, ProseSource::Product),
            "…",
            "{id:?} oversize prose cap"
        );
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
            let out = crate::redact::redact_prose_for_grammar(fenced, grammar, ProseSource::Product);
            let twice = crate::redact::redact_prose_for_grammar(&out, grammar, ProseSource::Product);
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
        let comment_bt_out = crate::redact::redact_prose_for_grammar(comment_bt, grammar, ProseSource::Product);
        assert!(!comment_bt_out.contains("987654321"), "{id:?} comment backtick leaked: {comment_bt_out:?}");

        // 2. Outer prose double-quoted strings on engines modeling DoubleQuote::String.
        if models_dq_string {
            for input in [r#"Deadlock on "SECRET_CANARY""#, r#"Deadlock on "SECRET_UNCLOSED"#] {
                let prose = crate::redact::redact_prose_for_grammar(input, grammar, ProseSource::Product);
                let label = culprit_model::sql::redact_finding_label_for_grammar(input, grammar, ProseSource::Product);
                assert!(!prose.contains("SECRET_"), "{id:?} outer prose leaked double-quoted literal: {prose:?}");
                assert!(!label.contains("SECRET_"), "{id:?} finding label leaked double-quoted literal: {label:?}");
                assert_eq!(
                    crate::redact::redact_prose_for_grammar(&prose, grammar, ProseSource::Product),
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
            let prose = crate::redact::redact_prose_for_grammar(input, grammar, ProseSource::Product);
            let label = culprit_model::sql::redact_finding_label_for_grammar(input, grammar, ProseSource::Product);
            assert!(!prose.contains(canary), "{id:?} outer prose leaked {canary}: {prose:?}");
            assert!(!label.contains(canary), "{id:?} finding label leaked {canary}: {label:?}");
            assert_eq!(
                crate::redact::redact_prose_for_grammar(&prose, grammar, ProseSource::Product),
                prose,
                "{id:?} outer prose prefix must be idempotent"
            );
        }
        // Ordinary English apostrophes in outer prose stay untouched.
        let english = "Plan 7 isn't the table's fault; don't rebuild yet";
        assert_eq!(crate::redact::redact_prose_for_grammar(english, grammar, ProseSource::Product), english, "{id:?}");

        // 4. Public ansi_quotes = true override must never weaken DoubleQuote::String masking.
        if models_dq_string {
            let sql_override =
                crate::redact::redact_sql_in_mode_for_grammar(r#"SELECT "SECRET_CANARY" FROM t"#, grammar, true);
            assert!(
                !sql_override.contains("SECRET_CANARY"),
                "{id:?} ansi_quotes=true override leaked double-quoted string: {sql_override:?}"
            );
            let prose_override = crate::redact::redact_prose_in_mode_for_grammar(
                r#"Deadlock on "SECRET_CANARY""#,
                grammar,
                true,
                ProseSource::Product,
            );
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
            "SELECT /* … */ ?",
            "{id:?} comments are masked"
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
            "CREATE TABLE t (a varchar(?), b decimal(?,?))",
            "{id:?} sized types are masked"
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
        let option = if grammar
            .redact_cut_clauses
            .iter()
            .any(|clause| clause.words.iter().any(|word| word.eq_ignore_ascii_case("OPTION")))
        {
            "SELECT * FROM t WHERE id = ? …"
        } else {
            "SELECT * FROM t WHERE id = ? OPTION (MAXDOP ?, FAST ?)"
        };
        assert_eq!(
            crate::redact::redact_sql_for_grammar("SELECT * FROM t WHERE id = 5 OPTION (MAXDOP 1, FAST 10)", grammar),
            option,
            "{id:?} OPTION cut follows the grammar"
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
        for sql in ["SET app.token = -SECRET_CANARY", "SET app.token = (SECRET_CANARY)", "PRAGMA key((SECRET_CANARY))"]
        {
            assert_redacted_and_idempotent(&id, grammar, sql, "SECRET_CANARY");
        }
        let settings = "SELECT 1 SETTINGS log_comment = -SECRET_CANARY";
        if grammar
            .redact_cut_clauses
            .iter()
            .any(|clause| clause.words.iter().any(|word| word.eq_ignore_ascii_case("SETTINGS")))
        {
            assert_redacted_and_idempotent(&id, grammar, settings, "SECRET_CANARY");
        }
        let unknown_owner = crate::redact::redact_sql_for_grammar(settings, grammar);
        assert!(
            !unknown_owner.contains("SECRET_CANARY"),
            "{id:?} settings canary on every admitted grammar: {unknown_owner:?}"
        );
        assert_eq!(crate::redact::redact_sql_for_grammar(&unknown_owner, grammar), unknown_owner);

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
        let prose_out = crate::redact::redact_prose_for_grammar(&deep_prose, grammar, ProseSource::Product);
        assert_eq!(
            prose_out, "Query `…` done",
            "{id:?} prose code span must fail closed past depth cap: {prose_out:?}"
        );
    }

    let oversize_parts = "[db].[dbo].[orders].[col] ".repeat((culprit_model::sql::MAX_REDACT_INPUT_BYTES / 26) + 2);
    assert!(oversize_parts.len() > culprit_model::sql::MAX_REDACT_INPUT_BYTES);
    let mssql_grammar = roster.require(&crate::engine_ids::MSSQL).unwrap().grammar();
    assert_eq!(culprit_model::sql::redact_expression_for_grammar(&oversize_parts, mssql_grammar), "…");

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

#[test]
fn explain_text_and_json_redaction_closes_all_five_round36_leaks_and_enforces_bounds() {
    let roster = culprit_portable_roster::builtin_roster();

    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        let policy = owner.plan_policy();

        // 1. Multi-line quotes and block comments carry scanner state across lines; unclosed quotes mask to EOF.
        let mut multiline_cases: Vec<(&str, &str)> = vec![
            ("Filter: (col = 'line1\nCANARY_ML_SINGLE')", "CANARY_ML_SINGLE"),
            ("Filter: (col = 'line1\nCANARY_ML_UNCLOSED", "CANARY_ML_UNCLOSED"),
            ("Filter: (col = /* line1\nCANARY_ML_COMMENT */ 1)", "CANARY_ML_COMMENT"),
            ("Filter: (col = /* line1\nCANARY_ML_COMMENT_UNCLOSED", "CANARY_ML_COMMENT_UNCLOSED"),
        ];
        if grammar.dollar_quote != culprit_model::dialect::DollarQuote::Disabled {
            multiline_cases.push(("Filter: (col = $$line1\nCANARY_ML_DOLLAR$$)", "CANARY_ML_DOLLAR"));
            multiline_cases.push(("Filter: (col = $$line1\nCANARY_ML_DOLLAR_OPEN", "CANARY_ML_DOLLAR_OPEN"));
        }
        for (plan, canary) in multiline_cases {
            for (label, once, twice) in [
                (
                    "redact_text_plan",
                    culprit_model::plan::redact_text_plan(plan, grammar),
                    culprit_model::plan::redact_text_plan(
                        &culprit_model::plan::redact_text_plan(plan, grammar),
                        grammar,
                    ),
                ),
                (
                    "redact_native_in",
                    crate::redact::redact_native_in(plan, policy),
                    crate::redact::redact_native_in(&crate::redact::redact_native_in(plan, policy), policy),
                ),
            ] {
                assert!(!once.contains(canary), "{id:?} {label} leaked {canary} in {once:?} (from {plan:?})");
                assert_eq!(once, twice, "{id:?} {label} must be idempotent for {plan:?}");
            }
        }

        // 2. Trailing figures accept only exact metric keys, strict numeric/range syntax, and ASCII space separators.
        for (plan, canary) in [
            ("Seq Scan on orders (cost=0.00..1.00\tssn=123-45-6789 secret=987654321token)", "123-45-6789"),
            ("Seq Scan on orders (cost=0.00..1.00\tssn=123-45-6789 secret=987654321token)", "987654321"),
            ("Seq Scan on orders (cost=0.00..1.00 secret=987654321token)", "987654321"),
            ("Seq Scan on orders (cost=0.00..1.00\trows=987654321)", "987654321"),
            ("Seq Scan on orders (cost=123-45-6789 rows=1)", "123-45-6789"),
        ] {
            let direct = culprit_model::plan::redact_text_plan(plan, grammar);
            assert!(!direct.contains(canary), "{id:?} redact_text_plan leaked {canary} in {direct:?}");
            assert_eq!(culprit_model::plan::redact_text_plan(&direct, grammar), direct);
            let native = crate::redact::redact_native_in(plan, policy);
            assert!(!native.contains(canary), "{id:?} redact_native_in leaked {canary} in {native:?}");
            assert_eq!(crate::redact::redact_native_in(&native, policy), native);
        }

        // 3. MEASURES lines enforce strict per-measure value grammars.
        for (plan, canary) in [
            ("Options: user_token=SECRET987654321", "SECRET987654321"),
            ("Options: user_token=SECRET987654321", "user_token"),
            ("Sort Method: quicksort SECRET_CANARY 987654321", "SECRET_CANARY"),
            ("Sort Method: quicksort SECRET_CANARY 987654321", "987654321"),
            ("Buffers: shared hit=1 SECRET_CANARY", "SECRET_CANARY"),
            ("Planning Time: 0.2 ms SECRET_CANARY", "SECRET_CANARY"),
        ] {
            let direct = culprit_model::plan::redact_text_plan(plan, grammar);
            assert!(!direct.contains(canary), "{id:?} redact_text_plan leaked {canary} in {direct:?}");
            assert_eq!(culprit_model::plan::redact_text_plan(&direct, grammar), direct);
            let native = crate::redact::redact_native_in(plan, policy);
            assert!(!native.contains(canary), "{id:?} redact_native_in leaked {canary} in {native:?}");
            assert_eq!(crate::redact::redact_native_in(&native, policy), native);
        }

        // 4. Unlisted Key: labels on continuation lines are withheld.
        for (plan, canary) in [
            ("  CANARY_SECRET: continuation", "CANARY_SECRET"),
            ("  CANARY_SECRET: continuation", "continuation"),
            ("  user_token: SECRET_VAL", "user_token"),
            ("  user_token: SECRET_VAL", "SECRET_VAL"),
        ] {
            let direct = culprit_model::plan::redact_text_plan(plan, grammar);
            assert!(!direct.contains(canary), "{id:?} redact_text_plan leaked {canary} in {direct:?}");
            assert_eq!(culprit_model::plan::redact_text_plan(&direct, grammar), direct);
            let native = crate::redact::redact_native_in(plan, policy);
            assert!(!native.contains(canary), "{id:?} redact_native_in leaked {canary} in {native:?}");
            assert_eq!(crate::redact::redact_native_in(&native, policy), native);
        }

        // 5. EXPLAIN JSON numbers and numeric/unit strings survive only under declared metric keys.
        let json_num = r#"{"value": 987654321, "Plan": {"Node Type": "Seq Scan", "Plan Rows": 100}}"#;
        let json_filter =
            r#"{"Filter": "987654321", "Secret": "8kB", "query_block": {"cost_info": {"query_cost": "1.25"}}}"#;
        let json_params = r#"{"Parameters": [987654321, "8kB", "SECRET_CANARY"]}"#;
        for (raw, canaries) in [
            (json_num, &["987654321"][..]),
            (json_filter, &["987654321", "8kB"][..]),
            (json_params, &["987654321", "8kB", "SECRET_CANARY"][..]),
        ] {
            let direct = culprit_model::plan::redact_json_plan(raw, grammar).expect("valid JSON");
            let native = crate::redact::redact_native_in(raw, policy);
            for canary in canaries {
                assert!(!direct.contains(canary), "{id:?} redact_json_plan leaked {canary} in {direct:?}");
                assert!(!native.contains(canary), "{id:?} redact_native_in leaked {canary} in {native:?}");
            }
            assert_eq!(culprit_model::plan::redact_json_plan(&direct, grammar).as_deref(), Some(direct.as_str()));
            assert_eq!(crate::redact::redact_native_in(&native, policy), native);
        }

        // 6. Resource caps: oversized inputs fail closed; deep JSON fails closed; linear output bound holds.
        let deep_json = format!("{}{}", "[".repeat(600), "]".repeat(600));
        assert_eq!(
            culprit_model::plan::redact_json_plan(&deep_json, grammar),
            None,
            "{id:?} deep JSON must fail closed"
        );
        let repeated = "  Filter: (col = 'CANARY_LINEAR')\n".repeat(4_096);
        let masked = crate::redact::redact_native_in(&repeated, policy);
        assert!(!masked.contains("CANARY_LINEAR"), "{id:?} linear plan leaked canary");
        assert!(masked.len() <= repeated.len() + 64, "{id:?} linear plan grew unexpectedly: {}", masked.len());
    }

    // Valid engine-declared measures and metric keys still survive cleanly.
    let pg_policy = roster.require(&crate::engine_ids::POSTGRES).unwrap().plan_policy();
    let pg_measures = "Planning Time: 0.2 ms\nExecution Time: 12.5 ms\nBuffers: shared hit=10 read=2, temp written=5\nSort Method: quicksort  Memory: 25kB\nOptions: Inlining false, Optimization false, Expressions true, Deforming true\nHeap Blocks: exact=42 lossy=3\nRows Removed by Filter: 12";
    assert_eq!(crate::redact::redact_native_in(pg_measures, pg_policy), pg_measures);
    let pg_json = crate::redact::redact_native_in(
        r#"{"value": 987654321, "Plan": {"Node Type": "Seq Scan", "Plan Rows": 100}}"#,
        pg_policy,
    );
    assert!(!pg_json.contains("987654321"), "{pg_json}");
    assert!(pg_json.contains("\"Plan Rows\": 100"), "{pg_json}");

    let mysql_policy = roster.require(&crate::engine_ids::MYSQL).unwrap().plan_policy();
    let mysql_json = crate::redact::redact_native_in(
        r#"{"Filter": "987654321", "Secret": "8kB", "query_block": {"cost_info": {"query_cost": "1.25"}}}"#,
        mysql_policy,
    );
    assert!(!mysql_json.contains("987654321") && !mysql_json.contains("8kB"), "{mysql_json}");
    assert!(mysql_json.contains("\"query_cost\": \"1.25\""), "{mysql_json}");

    let oversize_text = "x".repeat(culprit_model::plan::MAX_PLAN_BYTES + 1);
    assert_eq!(crate::redact::redact_native_in(&oversize_text, pg_policy), "…");
    let mut oversize_json = String::with_capacity(culprit_model::plan::MAX_PLAN_BYTES + 2);
    oversize_json.push('{');
    oversize_json.push_str(&" ".repeat(culprit_model::plan::MAX_PLAN_BYTES));
    oversize_json.push('}');
    assert_eq!(culprit_model::plan::redact_json_plan(&oversize_json, pg_policy.grammar()), None);
    assert_eq!(crate::redact::redact_native_in(&oversize_json, pg_policy), "…");
}

#[test]
fn plan_tree_props_and_facts_redact_by_owner_vocabulary_across_all_six_engines() {
    use culprit_model::plan::{
        NodeKind, PlanConversion, PlanConversionIssue, PlanExecutionMode, PlanFacts, PlanKind, PlanNode, PlanNodeFacts,
        PlanNodeNames, PlanParentRelationship, PortablePlan, TriggerTiming,
    };

    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let is_pg_family = id == crate::engine_ids::POSTGRES || id == crate::engine_ids::YUGABYTE;
        let is_mysql = id == crate::engine_ids::MYSQL;
        let is_mssql = id == crate::engine_ids::MSSQL;
        let mut root = PlanNode {
            id: 0,
            names: PlanNodeNames::default(),
            op: "Custom CANARY_OP".into(),
            kind: NodeKind::Scan,
            detail: Some("FILTER secret = 'CANARY_DETAIL' AND pin = 987654321".into()),
            object: Some("orders WHERE tok = 'CANARY_OBJ'".into()),
            index: Some("ix; CANARY_IDX".into()),
            seek_predicate: None,
            predicate: Some("note = 'SubPlan 1' AND (SubPlan 987654321) AND /* SubPlan 2 */ x = 1".into()),
            est_rows: 10.0,
            est_executions: 1.0,
            act_rows: None,
            act_executions: None,
            rows_read: None,
            table_rows: None,
            subtree_cost: 1.0,
            self_cost: 1.0,
            act_time_ms: None,
            runtime: None,
            warnings: vec![],
            props: culprit_model::Properties::new(),
            facts: PlanNodeFacts {
                selectivity_guess: Some("CANARY_SEL".into()),
                partition_pruning: Some("CANARY_PRUNE".into()),
                table_kind: Some("CANARY_TKIND".into()),
                index_method: Some("CANARY_IMETH".into()),
                storage: Some("CANARY_STOR".into()),
                join_buffer: is_mysql.then(|| "CANARY_JBUF".into()),
                join_buffer_join_type: is_mysql.then(|| "CANARY_JBUFT".into()),
                table_alias: Some("t; CANARY_ALIAS".into()),
                subplan_name: is_pg_family.then(|| "SubPlan CANARY_SP".into()),
                aggregate_strategy: is_pg_family.then(|| "CANARY_AGG".into()),
                table_missing: Some("t; CANARY_TMISS".into()),
                parent_relationship: is_pg_family.then(|| PlanParentRelationship::Other("CANARY_PREL".into())),
                actual_execution_mode: is_mssql.then(|| PlanExecutionMode::Other("CANARY_AMODE".into())),
                estimated_execution_mode: is_mssql.then(|| PlanExecutionMode::Other("CANARY_EMODE".into())),
                conversions: if is_mssql {
                    vec![PlanConversion {
                        issue: PlanConversionIssue::Other("CANARY_NCONV".into()),
                        expression: "a = 'CANARY_NCONV_E'".into(),
                    }]
                } else {
                    vec![]
                },
                possible_index_names: if is_mysql {
                    vec!["good_idx".into(), "bad; CANARY_PIDX".into()]
                } else {
                    vec![]
                },
                ..Default::default()
            },
            children: vec![],
        };
        root.props.insert("Rows".into(), "1200".into());
        root.props.insert("Filter".into(), "987654321".into());
        root.props.insert("SecretMetric".into(), "8kB".into());
        root.props.insert("SecretNumber".into(), "987654321".into());

        let mut plan_props = culprit_model::Properties::new();
        plan_props.insert("ElapsedMs".into(), "12.5".into());
        plan_props.insert("Rows".into(), "CANARY_BAD_METRIC".into());
        plan_props.insert("UnlistedProp".into(), "8kB".into());

        let portable = PortablePlan {
            engine: id.clone(),
            kind: PlanKind::Estimated,
            statement: Some("SELECT * FROM orders WHERE token = 'CANARY_STMT'".into()),
            total_cost: 1.0,
            root,
            warnings: vec![],
            index_hints: vec![],
            props: plan_props,
            facts: PlanFacts {
                flavor: Some("CANARY_FLAVOR".into()),
                server_version: Some("CANARY_VER".into()),
                parallelism_blocker: is_mssql.then(|| "CANARY_PBLOCK".into()),
                optimization_early_abort: is_mssql.then(|| "CANARY_EABORT".into()),
                memory_grant_warning: is_mssql.then(|| "CANARY_MWARN".into()),
                generic_plan_reason: Some("CANARY_GEN".into()),
                cost_basis: Some("CANARY_CBASIS".into()),
                statistics_maintenance: is_mssql.then(|| "CANARY_SMAINT".into()),
                query_hash: is_mssql.then(|| "CANARY_QHASH".into()),
                query_identifier: Some("CANARY_QID".into()),
                virtual_indexes: vec!["valid_vidx".into(), "bad; CANARY_VIDX".into()],
                trigger_timings: if is_pg_family {
                    vec![TriggerTiming {
                        name: "bad; CANARY_TNAME".into(),
                        relation: Some("bad; CANARY_TREL".into()),
                        time_ms: 2.0,
                        calls: Some(1.0),
                    }]
                } else {
                    vec![]
                },
                ..Default::default()
            },
            raw: None,
            insights: None,
            view: None,
        };
        let plan = crate::Plan::new(portable).unwrap();
        let redacted = crate::redact::redact_plan_in(crate::test_support::plan(&roster, &plan));
        let wire = serde_json::to_string(&redacted).unwrap();
        assert!(!wire.contains("CANARY_"), "{id:?} leaked canary: {wire}");
        assert!(!wire.contains("987654321"), "{id:?} leaked numeric canary: {wire}");
        assert!(!wire.contains("8kB"), "{id:?} leaked unlisted measurement: {wire}");
        assert!(!wire.contains("SubPlan 1"), "{id:?} leaked quoted SubPlan 1: {wire}");
        assert!(!wire.contains("SubPlan 2"), "{id:?} leaked commented SubPlan 2: {wire}");
        assert_eq!(redacted.portable().root.props.get("Rows").map(String::as_str), Some("1200"), "{id:?}");
        assert_eq!(redacted.portable().root.props.get("Filter").map(String::as_str), Some("?"), "{id:?}");
        assert_eq!(redacted.portable().root.props.get("SecretMetric"), None, "{id:?}");
        assert_eq!(redacted.portable().props.get("ElapsedMs").map(String::as_str), Some("12.5"), "{id:?}");
        assert_eq!(redacted.portable().props.get("Rows").map(String::as_str), Some("…"), "{id:?}");
        assert_eq!(redacted.portable().props.get("UnlistedProp"), None, "{id:?}");
        let again = crate::redact::redact_plan_in(crate::test_support::plan(&roster, &redacted));
        assert_eq!(serde_json::to_string(&again).unwrap(), wire, "{id:?} not idempotent");
    }
}

#[test]
fn portable_plan_redaction_strips_all_cross_engine_canaries_across_all_six_engines() {
    use culprit_model::plan::{
        NodeKind, PlanAutomaticIndex, PlanConversion, PlanConversionIssue, PlanExecutionMode, PlanFacts, PlanKind,
        PlanNode, PlanNodeFacts, PlanNodeNames, PlanParentRelationship, PortablePlan, TriggerTiming,
    };

    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let policy = owner.plan_policy();
        let portable = PortablePlan {
            engine: id.clone(),
            kind: PlanKind::Estimated,
            statement: Some("SELECT * FROM orders WHERE token = 'CANARY_XENG_STMT'".into()),
            total_cost: 1.0,
            root: PlanNode {
                id: 0,
                names: PlanNodeNames::default(),
                op: "Custom CANARY_XENG_OP".into(),
                kind: NodeKind::Scan,
                detail: Some("FILTER secret = 'CANARY_XENG_DETAIL'".into()),
                object: Some("orders WHERE tok = 'CANARY_XENG_OBJ'".into()),
                index: Some("ix; CANARY_XENG_IDX".into()),
                seek_predicate: None,
                predicate: Some("note = 'SubPlan 1' AND (SubPlan 987654321)".into()),
                est_rows: 10.0,
                est_executions: 1.0,
                act_rows: None,
                act_executions: None,
                rows_read: None,
                table_rows: None,
                subtree_cost: 1.0,
                self_cost: 1.0,
                act_time_ms: None,
                runtime: None,
                warnings: vec![],
                props: culprit_model::Properties::new(),
                facts: PlanNodeFacts {
                    join_buffer: Some("CANARY_XENG_JBUF".into()),
                    join_buffer_join_type: Some("CANARY_XENG_JBUFT".into()),
                    subplan_name: Some("SubPlan CANARY_XENG_SP".into()),
                    aggregate_strategy: Some("CANARY_XENG_AGG".into()),
                    parent_relationship: Some(PlanParentRelationship::Other("CANARY_XENG_PREL".into())),
                    actual_execution_mode: Some(PlanExecutionMode::Other("CANARY_XENG_AMODE".into())),
                    estimated_execution_mode: Some(PlanExecutionMode::Other("CANARY_XENG_EMODE".into())),
                    conversions: vec![PlanConversion {
                        issue: PlanConversionIssue::Other("CANARY_XENG_CONV".into()),
                        expression: "a = 'CANARY_XENG_CONVE'".into(),
                    }],
                    possible_index_names: vec!["good_idx".into(), "bad; CANARY_XENG_PIDX".into()],
                    automatic_index: Some(PlanAutomaticIndex {
                        table: "prod_db.orders".into(),
                        columns: vec!["customer_id".into(), "bad; CANARY_XENG_ACOL".into()],
                    }),
                    ..Default::default()
                },
                children: vec![],
            },
            warnings: vec![],
            index_hints: vec![],
            props: culprit_model::Properties::new(),
            facts: PlanFacts {
                parallelism_blocker: Some("CANARY_XENG_PBLOCK".into()),
                optimization_early_abort: Some("CANARY_XENG_EABORT".into()),
                memory_grant_warning: Some("CANARY_XENG_MWARN".into()),
                statistics_maintenance: Some("CANARY_XENG_SMAINT".into()),
                query_hash: Some("CANARY_XENG_QHASH".into()),
                trigger_timings: vec![TriggerTiming {
                    name: "bad; CANARY_XENG_TNAME".into(),
                    relation: Some("bad; CANARY_XENG_TREL".into()),
                    time_ms: 2.0,
                    calls: Some(1.0),
                }],
                ..Default::default()
            },
            raw: None,
            insights: None,
            view: None,
        };
        let redacted = culprit_plans::redact::redact_portable_plan(&portable, policy, None);
        let wire = serde_json::to_string(&redacted).unwrap();
        assert!(!wire.contains("CANARY_XENG_"), "{id:?} cross-engine portable redact leaked: {wire}");
        assert!(!wire.contains("987654321"), "{id:?} cross-engine portable redact leaked numeric: {wire}");
        let again = culprit_plans::redact::redact_portable_plan(&redacted, policy, None);
        assert_eq!(serde_json::to_string(&again).unwrap(), wire, "{id:?} portable redact not idempotent");
    }
}

#[test]
fn owner_scoped_plan_new_and_redact_plan_in_redacts_every_engine_native_fact_field() {
    use culprit_model::plan::{
        NodeKind, PlanAutomaticIndex, PlanConversion, PlanConversionIssue, PlanExecutionMode, PlanFacts, PlanKind,
        PlanNode, PlanNodeFacts, PlanNodeNames, PlanParentRelationship, PortablePlan, TriggerTiming,
    };

    let roster = culprit_portable_roster::builtin_roster();

    // PG & YB owner-admitted facts: valid enums/names survive, canaries drop.
    for id in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE] {
        let portable = PortablePlan {
            engine: id.clone(),
            kind: PlanKind::Estimated,
            statement: None,
            total_cost: 1.0,
            root: PlanNode {
                id: 1,
                names: PlanNodeNames::default(),
                op: "Seq Scan".into(),
                kind: NodeKind::Scan,
                detail: None,
                object: Some("prod_db.public.orders".into()),
                index: None,
                seek_predicate: None,
                predicate: None,
                est_rows: 10.0,
                est_executions: 1.0,
                act_rows: None,
                act_executions: None,
                rows_read: None,
                table_rows: None,
                subtree_cost: 1.0,
                self_cost: 1.0,
                act_time_ms: None,
                runtime: None,
                warnings: vec![],
                props: culprit_model::Properties::new(),
                facts: PlanNodeFacts {
                    subplan_name: Some("SubPlan 1".into()),
                    aggregate_strategy: Some("Hashed".into()),
                    parent_relationship: Some(PlanParentRelationship::Other("CANARY_PG_PREL".into())),
                    ..Default::default()
                },
                children: vec![],
            },
            warnings: vec![],
            index_hints: vec![],
            props: culprit_model::Properties::new(),
            facts: PlanFacts {
                trigger_timings: vec![TriggerTiming {
                    name: "trg_audit".into(),
                    relation: Some("prod_db.public.orders".into()),
                    time_ms: 1.5,
                    calls: Some(2.0),
                }],
                ..Default::default()
            },
            raw: None,
            insights: None,
            view: None,
        };
        let plan = crate::Plan::new(portable).unwrap();
        let redacted = crate::redact::redact_plan_in(crate::test_support::plan(&roster, &plan));
        let wire = serde_json::to_string(&redacted).unwrap();
        assert!(!wire.contains("CANARY_") && !wire.contains("prod_db"), "{id:?} leaked: {wire}");
        assert_eq!(redacted.portable().root.object.as_deref(), Some("public.orders"), "{id:?}");
        assert_eq!(redacted.portable().root.facts.subplan_name.as_deref(), Some("SubPlan 1"), "{id:?}");
        assert_eq!(redacted.portable().root.facts.aggregate_strategy.as_deref(), Some("Hashed"), "{id:?}");
        assert_eq!(redacted.portable().facts.trigger_timings[0].relation.as_deref(), Some("public.orders"), "{id:?}");
    }

    // MySQL owner-admitted facts.
    {
        let id = crate::engine_ids::MYSQL;
        let portable = PortablePlan {
            engine: id.clone(),
            kind: PlanKind::Estimated,
            statement: None,
            total_cost: 1.0,
            root: PlanNode {
                id: 1,
                names: PlanNodeNames::default(),
                op: "Table scan".into(),
                kind: NodeKind::Scan,
                detail: None,
                object: Some("prod_db.orders".into()),
                index: None,
                seek_predicate: None,
                predicate: None,
                est_rows: 10.0,
                est_executions: 1.0,
                act_rows: None,
                act_executions: None,
                rows_read: None,
                table_rows: None,
                subtree_cost: 1.0,
                self_cost: 1.0,
                act_time_ms: None,
                runtime: None,
                warnings: vec![],
                props: culprit_model::Properties::new(),
                facts: PlanNodeFacts {
                    join_buffer: Some("hash join".into()),
                    join_buffer_join_type: Some("CANARY_MY_JBUFT".into()),
                    possible_index_names: vec!["ix_orders_cust".into(), "bad; CANARY_MY_IDX".into()],
                    ..Default::default()
                },
                children: vec![],
            },
            warnings: vec![],
            index_hints: vec![],
            props: culprit_model::Properties::new(),
            facts: PlanFacts::default(),
            raw: None,
            insights: None,
            view: None,
        };
        let plan = crate::Plan::new(portable).unwrap();
        let redacted = crate::redact::redact_plan_in(crate::test_support::plan(&roster, &plan));
        let wire = serde_json::to_string(&redacted).unwrap();
        assert!(!wire.contains("CANARY_") && !wire.contains("prod_db"), "MySQL leaked: {wire}");
        assert_eq!(redacted.portable().root.object.as_deref(), Some("orders"));
        assert_eq!(redacted.portable().root.facts.join_buffer.as_deref(), Some("hash join"));
        assert_eq!(redacted.portable().root.facts.possible_index_names, vec!["ix_orders_cust".to_string()]);
    }

    // MSSQL owner-admitted facts.
    {
        let id = crate::engine_ids::MSSQL;
        let portable = PortablePlan {
            engine: id.clone(),
            kind: PlanKind::Estimated,
            statement: None,
            total_cost: 1.0,
            root: PlanNode {
                id: 1,
                names: PlanNodeNames::default(),
                op: "Index Seek".into(),
                kind: NodeKind::Seek,
                detail: None,
                object: Some("[prod_db].[dbo].[orders]".into()),
                index: None,
                seek_predicate: None,
                predicate: None,
                est_rows: 10.0,
                est_executions: 1.0,
                act_rows: None,
                act_executions: None,
                rows_read: None,
                table_rows: None,
                subtree_cost: 1.0,
                self_cost: 1.0,
                act_time_ms: None,
                runtime: None,
                warnings: vec![],
                props: culprit_model::Properties::new(),
                facts: PlanNodeFacts {
                    actual_execution_mode: Some(PlanExecutionMode::Other("CANARY_MS_AMODE".into())),
                    estimated_execution_mode: Some(PlanExecutionMode::Row),
                    conversions: vec![PlanConversion {
                        issue: PlanConversionIssue::Other("CANARY_MS_CONV".into()),
                        expression: "CONVERT(int, 'CANARY_MS_VAL')".into(),
                    }],
                    ..Default::default()
                },
                children: vec![],
            },
            warnings: vec![],
            index_hints: vec![],
            props: culprit_model::Properties::new(),
            facts: PlanFacts {
                parallelism_blocker: Some("MaxDOPSetToOne".into()),
                optimization_early_abort: Some("TimeOut".into()),
                memory_grant_warning: Some("CANARY_MS_MWARN".into()),
                statistics_maintenance: Some("UPDATE STATISTICS".into()),
                query_hash: Some("0x0123456789ABCDEF".into()),
                ..Default::default()
            },
            raw: None,
            insights: None,
            view: None,
        };
        let plan = crate::Plan::new(portable).unwrap();
        let redacted = crate::redact::redact_plan_in(crate::test_support::plan(&roster, &plan));
        let wire = serde_json::to_string(&redacted).unwrap();
        assert!(!wire.contains("CANARY_") && !wire.contains("prod_db"), "MSSQL leaked: {wire}");
        assert_eq!(redacted.portable().root.object.as_deref(), Some("[dbo].[orders]"));
        assert_eq!(redacted.portable().facts.parallelism_blocker.as_deref(), Some("MaxDOPSetToOne"));
        assert_eq!(redacted.portable().facts.query_hash.as_deref(), Some("0x0123456789ABCDEF"));
    }

    // SQLite owner-admitted `automatic_index`.
    {
        let id = crate::engine_ids::SQLITE;
        let portable = PortablePlan {
            engine: id.clone(),
            kind: PlanKind::Estimated,
            statement: None,
            total_cost: 1.0,
            root: PlanNode {
                id: 1,
                names: PlanNodeNames::default(),
                op: "SEARCH".into(),
                kind: NodeKind::Seek,
                detail: None,
                object: Some("attached_vault.orders".into()),
                index: None,
                seek_predicate: None,
                predicate: None,
                est_rows: 10.0,
                est_executions: 1.0,
                act_rows: None,
                act_executions: None,
                rows_read: None,
                table_rows: None,
                subtree_cost: 1.0,
                self_cost: 1.0,
                act_time_ms: None,
                runtime: None,
                warnings: vec![],
                props: culprit_model::Properties::new(),
                facts: PlanNodeFacts {
                    automatic_index: Some(PlanAutomaticIndex {
                        table: "attached_vault.orders".into(),
                        columns: vec!["customer_id".into(), "bad; CANARY_SQ_COL".into()],
                    }),
                    ..Default::default()
                },
                children: vec![],
            },
            warnings: vec![],
            index_hints: vec![],
            props: culprit_model::Properties::new(),
            facts: PlanFacts::default(),
            raw: None,
            insights: None,
            view: None,
        };
        let plan = crate::Plan::new(portable).unwrap();
        let redacted = crate::redact::redact_plan_in(crate::test_support::plan(&roster, &plan));
        let wire = serde_json::to_string(&redacted).unwrap();
        assert!(!wire.contains("CANARY_") && !wire.contains("attached_vault"), "SQLite leaked: {wire}");
        assert_eq!(redacted.portable().root.object.as_deref(), Some("orders"));
        let auto = redacted.portable().root.facts.automatic_index.as_ref().unwrap();
        assert_eq!(auto.table, "orders");
        assert_eq!(auto.columns, vec!["customer_id".to_string()]);
    }
}

#[test]
fn multiline_unlisted_label_fails_closed_without_operator_fallthrough_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in roster.engines() {
        let id = owner.id();
        let policy = owner.plan_policy();
        let profile = policy.plan_profile();
        for (label, input, canary) in [
            ("Filter", "Filter: (col = 'line1\nCANARY_ML_SINGLE')", "CANARY_ML_SINGLE"),
            ("Sort", "Sort: (col = 'line1\nCANARY_ML_SORT')", "CANARY_ML_SORT"),
        ] {
            let once = crate::redact::redact_native_in(input, policy);
            let twice = crate::redact::redact_native_in(&once, policy);
            assert!(!once.contains(canary), "{id:?} leaked {canary} in {once:?}");
            assert_eq!(once, twice, "{id:?} multiline label redaction must be idempotent for {input:?}");
            let label_declared = profile.plan_text_labels.iter().any(|known| known.eq_ignore_ascii_case(label));
            if !label_declared {
                assert_eq!(
                    once, "…",
                    "{id:?} does not declare {label:?} as a text label and must fail closed instead of falling through"
                );
            }
        }
    }
}

#[test]
fn round40_criticals_explain_operators_multiline_comments_and_user_functions_never_leak() {
    use culprit_model::plan::{NodeKind, PlanFacts, PlanKind, PlanNode, PlanNodeFacts, PlanNodeNames, PortablePlan};

    let roster = culprit_portable_roster::builtin_roster();

    // Critical #7: SQLite VIRTUAL TABLE INDEX tails and attached database qualifiers.
    let sqlite_policy = roster.require(&crate::engine_ids::SQLITE).unwrap().plan_policy();
    let sqlite_vtab = "|--SCAN vtab_csv VIRTUAL TABLE INDEX 0:filename=/etc/passwd&token=SECRET_VTAB";
    let sqlite_vtab_out = crate::redact::redact_native_in(sqlite_vtab, sqlite_policy);
    for canary in ["/etc/passwd", "SECRET_VTAB", "filename", "token"] {
        assert!(!sqlite_vtab_out.contains(canary), "sqlite vtab leaked {canary}: {sqlite_vtab_out:?}");
    }
    assert_eq!(crate::redact::redact_native_in(&sqlite_vtab_out, sqlite_policy), sqlite_vtab_out);

    let sqlite_attached = "|--SCAN attached_vault.orders";
    let sqlite_attached_out = crate::redact::redact_native_in(sqlite_attached, sqlite_policy);
    assert!(!sqlite_attached_out.contains("attached_vault"), "sqlite attached db leaked: {sqlite_attached_out:?}");
    assert!(sqlite_attached_out.contains("orders"), "sqlite table should stay: {sqlite_attached_out:?}");
    assert_eq!(crate::redact::redact_native_in(&sqlite_attached_out, sqlite_policy), sqlite_attached_out);

    let sqlite_junk = "|--SCAN orders host=prod.internal /etc/passwd";
    let sqlite_junk_out = crate::redact::redact_native_in(sqlite_junk, sqlite_policy);
    assert!(
        !sqlite_junk_out.contains("prod.internal") && !sqlite_junk_out.contains("/etc/passwd"),
        "{sqlite_junk_out:?}"
    );
    assert_eq!(crate::redact::redact_native_in(&sqlite_junk_out, sqlite_policy), sqlite_junk_out);

    // Critical #7: MySQL EXPLAIN TREE database qualifier stripping and arbitrary tail rejection.
    let mysql_policy = roster.require(&crate::engine_ids::MYSQL).unwrap().plan_policy();
    let mysql_tree = "-> Index lookup on prod_db.orders using ix (k='(cost=1 rows=1) SECRET_MYSQL')  (cost=1 rows=1)";
    let mysql_out = crate::redact::redact_native_in(mysql_tree, mysql_policy);
    for canary in ["prod_db", "SECRET_MYSQL"] {
        assert!(!mysql_out.contains(canary), "mysql tree leaked {canary}: {mysql_out:?}");
    }
    assert!(mysql_out.contains("orders") && mysql_out.contains("(cost=1 rows=1)"), "{mysql_out:?}");
    assert_eq!(crate::redact::redact_native_in(&mysql_out, mysql_policy), mysql_out);

    let mysql_backtick = "-> Index lookup on `prod_db`.`orders` using `ix` (k='SECRET_BT')  (cost=1 rows=1)";
    let mysql_bt_out = crate::redact::redact_native_in(mysql_backtick, mysql_policy);
    assert!(!mysql_bt_out.contains("prod_db") && !mysql_bt_out.contains("SECRET_BT"), "{mysql_bt_out:?}");
    assert_eq!(crate::redact::redact_native_in(&mysql_bt_out, mysql_policy), mysql_bt_out);

    let mysql_junk = "-> Nested loop inner join host=prod.internal secret=CANARY_MY_JUNK  (cost=1 rows=1)";
    let mysql_junk_out = crate::redact::redact_native_in(mysql_junk, mysql_policy);
    assert!(
        !mysql_junk_out.contains("prod.internal") && !mysql_junk_out.contains("CANARY_MY_JUNK"),
        "{mysql_junk_out:?}"
    );

    // Critical #7: ClickHouse remote/URL endpoints and database qualifiers.
    let ch_policy = roster.require(&crate::engine_ids::CLICKHOUSE).unwrap().plan_policy();
    for (input, canaries) in [
        (
            "ReadFromRemote (prod-shard-01.internal:9000, secret_db.events)",
            &["prod-shard", "internal", "9000", "secret_db"][..],
        ),
        (
            "ReadFromRemoteParallelReplicas (prod-shard-02.internal:9440, secret_db.events)",
            &["prod-shard", "internal", "9440", "secret_db"][..],
        ),
        ("ReadFromMergeTree (secret_db.events)", &["secret_db"][..]),
    ] {
        let out = crate::redact::redact_native_in(input, ch_policy);
        for canary in canaries {
            assert!(!out.contains(canary), "clickhouse leaked {canary} in {out:?} (from {input:?})");
        }
        assert_eq!(crate::redact::redact_native_in(&out, ch_policy), out);
    }

    // Critical #7: PostgreSQL / YugabyteDB InitPlan, CTE, and 3-/4-part Foreign/Seq Scan lines.
    for id in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE] {
        let policy = roster.require(&id).unwrap().plan_policy();
        let bad_initplan = "InitPlan 1 (host=prod.internal, secret=CANARY_IP)";
        let out = crate::redact::redact_native_in(bad_initplan, policy);
        assert!(!out.contains("prod.internal") && !out.contains("CANARY_IP"), "{id:?}: {out:?}");
        assert_eq!(crate::redact::redact_native_in(&out, policy), out);

        let good_initplan = "InitPlan 1 (returns $0, $1)";
        assert_eq!(crate::redact::redact_native_in(good_initplan, policy), good_initplan);

        let bad_cte = "CTE secret_host/etc/passwd";
        let out = crate::redact::redact_native_in(bad_cte, policy);
        assert!(!out.contains("secret_host") && !out.contains("/etc/passwd"), "{id:?}: {out:?}");

        let good_cte = "CTE orders_cte";
        assert_eq!(crate::redact::redact_native_in(good_cte, policy), good_cte);

        let foreign = "Foreign Scan on prod_db.public.t  (cost=0.00..1.00 rows=1 width=4)";
        let out = crate::redact::redact_native_in(foreign, policy);
        assert!(!out.contains("prod_db"), "{id:?} foreign scan leaked db: {out:?}");
        assert!(out.contains("public.t") && out.contains("(cost=0.00..1.00 rows=1 width=4)"), "{id:?}: {out:?}");
        assert_eq!(crate::redact::redact_native_in(&out, policy), out);

        let arbitrary = "Seq Scan on orders host=prod.internal secret=CANARY_PG_JUNK  (cost=0.00..1.00 rows=1 width=4)";
        let out = crate::redact::redact_native_in(arbitrary, policy);
        assert!(!out.contains("prod.internal") && !out.contains("CANARY_PG_JUNK"), "{id:?}: {out:?}");
    }

    // Critical #8: Multiline closed comment/quote on EXPLAIN operator line must not bypass fail-closed filtering.
    for owner in roster.engines() {
        let id = owner.id();
        let policy = owner.plan_policy();
        for (input, canaries) in [
            (
                "Seq Scan on orders /* a\nb */  Remote Server: prod_billing_srv",
                &["Remote Server", "prod_billing_srv"][..],
            ),
            ("Seq Scan on orders 'a\nb'  Remote Server: prod_billing_srv", &["Remote Server", "prod_billing_srv"][..]),
            ("Filter: (x = /* a\nb */ 1)  Remote Server: prod_billing_srv", &["Remote Server", "prod_billing_srv"][..]),
        ] {
            let out = crate::redact::redact_native_in(input, policy);
            for canary in canaries {
                assert!(!out.contains(canary), "{id:?} multiline bypass leaked {canary} in {out:?}");
            }
            assert_eq!(crate::redact::redact_native_in(&out, policy), out, "{id:?} not idempotent for {input:?}");
        }
    }

    // Critical #9: PlanNode.facts.user_functions must strip server/DB qualifiers and drop non-identifiers on all 6 engines.
    for owner in roster.engines() {
        let id = owner.id();
        let policy = owner.plan_policy();
        let portable = PortablePlan {
            engine: id.clone(),
            kind: PlanKind::Estimated,
            statement: None,
            total_cost: 1.0,
            root: PlanNode {
                id: 0,
                names: PlanNodeNames::default(),
                op: policy.plan_profile().plan_operators.first().copied().unwrap_or("Scan").into(),
                kind: NodeKind::Scan,
                detail: None,
                object: None,
                index: None,
                seek_predicate: None,
                predicate: None,
                est_rows: 1.0,
                est_executions: 1.0,
                act_rows: None,
                act_executions: None,
                rows_read: None,
                table_rows: None,
                subtree_cost: 1.0,
                self_cost: 1.0,
                act_time_ms: None,
                runtime: None,
                warnings: vec![],
                props: culprit_model::Properties::new(),
                facts: PlanNodeFacts {
                    user_functions: vec![
                        "prod_srv.prod_db.dbo.fn_x".into(),
                        "[prod_srv].[prod_db].[dbo].[fn_y]".into(),
                        "prod_db.fn_z".into(),
                        "fn_ok".into(),
                        "fn_bad; SELECT 'SECRET_UF'".into(),
                    ],
                    ..Default::default()
                },
                children: vec![],
            },
            warnings: vec![],
            index_hints: vec![],
            props: culprit_model::Properties::new(),
            facts: PlanFacts::default(),
            raw: None,
            insights: None,
            view: None,
        };
        let redacted = culprit_plans::redact::redact_portable_plan(&portable, policy, None);
        assert_plan_fact_qualifier_limits(portable.clone(), policy);
        let funcs = &redacted.root.facts.user_functions;
        let wire = serde_json::to_string(funcs).unwrap();
        assert!(!wire.contains("prod_srv"), "{id:?} user_functions leaked server: {wire}");
        assert!(
            !wire.contains("SECRET_UF") && !wire.contains("fn_bad"),
            "{id:?} user_functions leaked non-ident: {wire}"
        );
        assert!(funcs.iter().any(|f| f == "fn_ok"), "{id:?} lost valid user function: {wire}");
        if id == crate::engine_ids::MYSQL || id == crate::engine_ids::CLICKHOUSE || id == crate::engine_ids::SQLITE {
            assert!(!wire.contains("prod_db"), "{id:?} user_functions leaked 2-part db qualifier: {wire}");
            assert!(!wire.contains("dbo"), "{id:?} user_functions must keep 1 part: {wire}");
            assert!(funcs.iter().any(|f| f == "fn_x"), "{id:?} expected fn_x: {wire}");
            assert!(funcs.iter().any(|f| f == "fn_z"), "{id:?} expected fn_z: {wire}");
        } else {
            assert!(!wire.contains("prod_db.dbo"), "{id:?} user_functions leaked 3-/4-part db qualifier: {wire}");
            assert!(funcs.iter().any(|f| f == "dbo.fn_x"), "{id:?} expected dbo.fn_x: {wire}");
        }
        if id == crate::engine_ids::MSSQL {
            let plan = crate::Plan::new(portable).unwrap();
            let full = crate::redact::redact_plan_in(crate::test_support::plan(&roster, &plan));
            let full_wire = serde_json::to_string(&full.portable().root.facts.user_functions).unwrap();
            assert!(!full_wire.contains("prod_srv") && !full_wire.contains("prod_db.dbo"), "{full_wire}");
            assert!(full.portable().root.facts.user_functions.iter().any(|f| f == "[dbo].[fn_y]"), "{full_wire}");
        }
    }
}

fn assert_plan_fact_qualifier_limits(mut plan: culprit_model::plan::PortablePlan, policy: culprit_model::PlanPolicy) {
    use culprit_model::plan::{PlanIndexColumns, TriggerTiming};
    use culprit_plans::redact::redact_portable_plan;

    let qualified = "shop.ix_orders";
    let index = PlanIndexColumns { name: qualified.into(), columns: vec!["order_id".into()], hash_columns: None };
    plan.facts.virtual_indexes = vec![qualified.into()];
    plan.facts.trigger_timings = vec![TriggerTiming {
        name: "shop.audit_orders".into(),
        relation: Some("shop.orders".into()),
        time_ms: 1.0,
        calls: Some(1.0),
    }];
    plan.root.facts.possible_index_names = vec![qualified.into()];
    plan.root.facts.possible_index_columns = Some(vec![index.clone()]);
    plan.root.facts.table_indexes = Some(vec![index]);

    let once = redact_portable_plan(&plan, policy, None);
    let prefix = if policy.plan_ident_keep_parts() == 1 { "" } else { "shop." };
    let expected = format!("{prefix}ix_orders");
    assert_eq!(once.facts.virtual_indexes, [expected.as_str()]);
    assert_eq!(once.root.facts.possible_index_names, [expected.as_str()]);
    for indexes in [&once.root.facts.table_indexes, &once.root.facts.possible_index_columns] {
        let index = &indexes.as_ref().unwrap()[0];
        assert_eq!(index.name, expected);
        assert_eq!(index.columns, ["order_id"]);
    }
    let trigger = &once.facts.trigger_timings[0];
    assert_eq!(trigger.name, format!("{prefix}audit_orders"));
    assert_eq!(trigger.relation.as_ref().unwrap(), &format!("{prefix}orders"));
    let twice = redact_portable_plan(&once, policy, None);
    assert_eq!(once.facts, twice.facts);
    assert_eq!(once.root.facts, twice.root.facts);
}

#[test]
fn digit_prefixed_plan_identifiers_preserve_valid_names_and_mask_numbers() {
    use culprit_model::plan::{
        NodeKind, PlanFacts, PlanKind, PlanNode, PlanNodeFacts, PlanNodeNames, PortablePlan, SqlIdent,
    };

    let roster = culprit_portable_roster::builtin_roster();
    let make_plan = |engine: culprit_model::EngineId, index: &str, op: &str| PortablePlan {
        engine,
        kind: PlanKind::Estimated,
        statement: None,
        total_cost: 1.0,
        root: PlanNode {
            id: 0,
            // A control character is refused by `SqlIdent` itself (asserted below), so the typed slot stays empty.
            names: PlanNodeNames { index: SqlIdent::new(index).ok(), ..Default::default() },
            op: op.into(),
            kind: NodeKind::Seek,
            detail: None,
            object: Some("orders".into()),
            index: Some(index.into()),
            seek_predicate: None,
            predicate: None,
            est_rows: 10.0,
            est_executions: 1.0,
            act_rows: None,
            act_executions: None,
            rows_read: None,
            table_rows: None,
            subtree_cost: 1.0,
            self_cost: 1.0,
            act_time_ms: None,
            runtime: None,
            warnings: vec![],
            props: culprit_model::Properties::new(),
            facts: PlanNodeFacts::default(),
            children: vec![],
        },
        warnings: vec![],
        index_hints: vec![],
        props: culprit_model::Properties::new(),
        facts: PlanFacts::default(),
        raw: None,
        insights: None,
        view: None,
    };

    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        let policy = owner.plan_policy();
        let op = policy.plan_profile().plan_operators[0];

        // 1. Digit-prefixed identifiers with `_` (e.g. TimescaleDB chunk indexes) survive in name slots on every engine.
        for valid in ["14_sensor_readings_pkey", "2026_01_events", "1_2_orders_idx", "0_orders"] {
            assert!(make_plan(id.clone(), valid, op).root.names.index.is_some(), "{id:?} setup must type {valid:?}");
            let redacted = culprit_plans::redact::redact_portable_plan(&make_plan(id.clone(), valid, op), policy, None);
            assert_eq!(redacted.root.index.as_deref(), Some(valid), "{id:?} must keep {valid:?}");
            assert_eq!(
                redacted.root.names.index.as_ref().map(SqlIdent::as_str),
                Some(valid),
                "{id:?} names.index must keep {valid:?}"
            );
        }

        // Qualified digit-prefixed identifiers (`public.14_sensor_readings_pkey`) survive in `PlanNode.index`.
        let qualified = culprit_plans::redact::redact_portable_plan(
            &make_plan(id.clone(), "public.14_sensor_readings_pkey", op),
            policy,
            None,
        );
        assert_eq!(
            qualified.root.index.as_deref(),
            Some(if policy.plan_ident_keep_parts() == 1 {
                "14_sensor_readings_pkey"
            } else {
                "public.14_sensor_readings_pkey"
            }),
            "{id:?} must keep the admitted parts of the digit-prefixed index"
        );

        // 2. Position decides, not shape: single bounded digit-leading identifier tokens with a letter
        //    survive in closed name slots on every engine, and are masked whole in expression text on every engine.
        for slot_token in [
            "2026orders",
            "1a",
            "42idx",
            "1e10",
            "5E3",
            "0xDEADBEEF",
            "0xDEAD_BEEF",
            "0x1Ap2",
            "0b1010",
            "0o755",
            "0o999",
        ] {
            assert!(
                make_plan(id.clone(), slot_token, op).root.names.index.is_some(),
                "{id:?} setup must type {slot_token:?}"
            );
            let redacted =
                culprit_plans::redact::redact_portable_plan(&make_plan(id.clone(), slot_token, op), policy, None);
            assert_eq!(redacted.root.index.as_deref(), Some(slot_token), "{id:?} name slot {slot_token:?}");
            assert_eq!(
                redacted.root.names.index.as_ref().map(SqlIdent::as_str),
                Some(slot_token),
                "{id:?} names.index slot {slot_token:?}"
            );
            let expr = format!("(x = {slot_token})");
            assert_eq!(
                culprit_model::plan::redact_plan_expression_for_grammar(&expr, grammar),
                "(x = ?)",
                "{id:?} expression must mask {slot_token:?} whole"
            );
        }

        // 3. Pure numbers, underscore-grouped digits, decimals, signed exponents, and multi-token inputs
        //    are never valid Class-2 tokens (`root.index == None`), while Class-1 delimited `names.index`
        //    keeps each valid component intact and renders it strictly quoted via `grammar.quote_strict`,
        //    withholding only empty, over-bound (>128B), control (`Cc`), or format (`Cf`) characters.
        let bad_tokens = [
            "123",
            "987654321",
            "1_234",
            "14_000",
            "14_",
            "1.5",
            "1.5foo",
            "1e-3",
            "1e+3foo",
            "123 orders",
            "14 sensor_readings_pkey",
            "14_sensor orders",
            "public.123",
            "public.1_234",
        ];
        assert!(!culprit_model::plan::is_valid_decoded_plan_ident(""));
        let overbound = "a".repeat(129);
        assert!(make_plan(id.clone(), &overbound, op).root.names.index.is_some(), "{id:?} setup must type over-bound");
        let over_redacted =
            culprit_plans::redact::redact_portable_plan(&make_plan(id.clone(), &overbound, op), policy, None);
        assert_eq!(over_redacted.root.index, None, "{id:?} must drop over-bound Class-2 index");
        assert_eq!(over_redacted.root.names.index, None, "{id:?} must drop over-bound Class-1 names.index");

        for bad in bad_tokens {
            assert!(make_plan(id.clone(), bad, op).root.names.index.is_some(), "{id:?} setup must type {bad:?}");
            let redacted = culprit_plans::redact::redact_portable_plan(&make_plan(id.clone(), bad, op), policy, None);
            assert_eq!(redacted.root.index, None, "{id:?} must drop non-identifier {bad:?}");
            assert_eq!(
                redacted.root.names.index.as_ref().map(SqlIdent::as_str),
                Some(bad),
                "{id:?} Class-1 names.index keeps single component {bad:?}"
            );
            let quoted = grammar.quote_strict(bad).unwrap();
            let input = culprit_plans::insights::PlanInput::for_policy(&redacted, policy);
            let tree = culprit_plans::export::format_plan_tree_in(input);
            assert!(tree.contains(&quoted), "{id:?} tree must quote Class-1 index {quoted:?}: {tree}");
            assert_plan_never_unquoted(
                &tree,
                grammar,
                &[bad],
                &[bad],
                PlanRenderFormat::Plain,
                &format!("{id:?} tree"),
            );
            let where_text = culprit_plans::export::where_for_grammar(&redacted.root, grammar);
            assert!(where_text.contains(&quoted), "{id:?} where_for_grammar must quote {quoted:?}: {where_text}");
            assert_plan_never_unquoted(
                &where_text,
                grammar,
                &[bad],
                &[bad],
                PlanRenderFormat::Plain,
                &format!("{id:?} where"),
            );

            // Same 14 values with a format (`\u{202E}`) or control (`\x07`) char inserted are withheld in Class 1 too.
            for injected in [format!("{bad}\u{202E}x"), format!("{bad}\x07x")] {
                if injected.contains('\x07') {
                    assert!(
                        SqlIdent::new(injected.as_str()).is_err(),
                        "{id:?} SqlIdent must refuse Cc-bearing {injected:?}"
                    );
                } else {
                    assert!(
                        make_plan(id.clone(), &injected, op).root.names.index.is_some(),
                        "{id:?} setup must type Cf-bearing {injected:?}"
                    );
                }
                let bad_redacted =
                    culprit_plans::redact::redact_portable_plan(&make_plan(id.clone(), &injected, op), policy, None);
                assert_eq!(bad_redacted.root.index, None);
                assert_eq!(
                    bad_redacted.root.names.index, None,
                    "{id:?} Class-1 names.index must withhold Cc/Cf-bearing {injected:?}"
                );
            }
        }
    }

    // Provenance check across all text plan decoders: feeding each of the 14 Class-2-rejected tokens
    // into an unquoted text-plan index slot produces NEITHER `index` NOR `names.index`.
    let scope = crate::analysis::plan_presentation::scope(&roster);
    for bad in [
        "123",
        "987654321",
        "1_234",
        "14_000",
        "14_",
        "1.5",
        "1.5foo",
        "1e-3",
        "1e+3foo",
        "123 orders",
        "14 sensor_readings_pkey",
        "14_sensor orders",
        "public.123",
        "public.1_234",
    ] {
        let pg_parsed = culprit_plans::read_plan_in(
            &format!("Index Scan using {bad} on orders  (cost=0.00..1.00 rows=1 width=4)"),
            culprit_plans::PlanSource::Hint(&crate::engine_ids::POSTGRES),
            true,
            scope,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(pg_parsed.portable().root.index, None, "PG text index must reject {bad:?}");
        assert_eq!(pg_parsed.portable().root.names.index, None, "PG text names.index must reject {bad:?}");

        let mysql_parsed = culprit_plans::read_plan_in(
            &format!("-> Index lookup on orders using {bad} (k=1)  (cost=1.0 rows=1)"),
            culprit_plans::PlanSource::Hint(&crate::engine_ids::MYSQL),
            true,
            scope,
            |_, _| {},
        )
        .unwrap();
        assert_eq!(mysql_parsed.portable().root.index, None, "MySQL TREE index must reject {bad:?}");
        assert_eq!(mysql_parsed.portable().root.names.index, None, "MySQL TREE names.index must reject {bad:?}");

        let sqlite_parsed = culprit_plans::read_plan_in(
            &format!("QUERY PLAN\n|--SEARCH orders USING INDEX {bad} (k=?)"),
            culprit_plans::PlanSource::Hint(&crate::engine_ids::SQLITE),
            true,
            scope,
            |_, _| {},
        )
        .unwrap();
        let step = &sqlite_parsed.portable().root.children[0];
        assert_eq!(step.index, None, "SQLite text index must reject {bad:?}");
        assert_eq!(step.names.index, None, "SQLite text names.index must reject {bad:?}");
    }

    // EXPLAIN JSON and text plans preserve single bounded digit-leading names in name slots
    // while stripping DB qualifiers and masking digit-leading tokens in expressions and non-identifiers.
    let pg = roster.require(&crate::engine_ids::POSTGRES).unwrap().plan_policy();
    let pg_json = crate::redact::redact_native_in(
        r#"{"Plan":{"Node Type":"Index Scan","Index Name":"14_sensor_readings_pkey","Relation Name":"_hyper_1_14_chunk"}}"#,
        pg,
    );
    assert!(pg_json.contains("14_sensor_readings_pkey"), "PG JSON lost 14_sensor_readings_pkey: {pg_json}");
    let pg_mixed_json = crate::redact::redact_native_in(
        r#"{"Plan":{"Node Type":"Index Scan","Index Name":"123\u202Eorders","Relation Name":"2026orders","Filter":"(x = 2026orders)"}}"#,
        pg,
    );
    assert!(!pg_mixed_json.contains("123"), "PG JSON leaked Cf-bearing Index Name: {pg_mixed_json}");
    assert!(pg_mixed_json.contains(r#""Relation Name": "2026orders""#), "PG JSON Relation Name slot: {pg_mixed_json}");
    assert!(pg_mixed_json.contains(r#""Filter": "(x = ?)""#), "PG JSON Filter must mask 2026orders: {pg_mixed_json}");
    let pg_class1_json = crate::redact::redact_native_in(
        r#"{"Plan":{"Node Type":"Index Scan","Index Name":"123 orders","Relation Name":"2026orders"}}"#,
        pg,
    );
    assert!(pg_class1_json.contains(r#""Index Name": "123 orders""#), "PG Class-1 JSON Index Name: {pg_class1_json}");
    let pg_class2_text =
        crate::redact::redact_native_in("Index Scan using 123 orders on orders  (cost=0.00..1.00 rows=1 width=4)", pg);
    assert!(!pg_class2_text.contains("123"), "PG Class-2 text leaked multi-token Index Name: {pg_class2_text}");

    let mysql = roster.require(&crate::engine_ids::MYSQL).unwrap().plan_policy();
    let mysql_text = crate::redact::redact_native_in(
        "-> Index lookup on prod_db.2026orders using 14_sensor_readings_pkey (id=42)  (cost=1.0 rows=1)",
        mysql,
    );
    assert!(
        mysql_text.contains("2026orders") && mysql_text.contains("14_sensor_readings_pkey"),
        "MySQL EXPLAIN text lost digit-prefixed ident: {mysql_text}"
    );
    assert!(!mysql_text.contains("prod_db") && !mysql_text.contains("42"), "MySQL EXPLAIN text leaked: {mysql_text}");
}

#[test]
fn round42b_t1_c1_lone_cr_same_line_labels_and_nospace_colons_withhold_across_engines() {
    let roster = culprit_portable_roster::builtin_roster();

    // Cross-engine checks: lone `\r`, same-line label after quote/comment, no-space `:` and `:=`.
    for owner in roster.engines() {
        let id = owner.id();
        let policy = owner.plan_policy();
        for (input, canaries) in [
            ("Filter: (x = 1)\rRemote Server: prod_billing_srv", &["Remote Server", "prod_billing_srv"][..]),
            ("Seq Scan on orders\rRemote Server: prod_billing_srv", &["Remote Server", "prod_billing_srv"][..]),
            ("Filter: (x = 'a')  Remote Server: prod_billing_srv", &["Remote Server", "prod_billing_srv"][..]),
            (
                "Filter: (x = 'a')  Remote Server: prod_billing_srv /*\nend */",
                &["Remote Server", "prod_billing_srv"][..],
            ),
            (
                "Filter: (x = /* a /* b */ c */ 1)  Remote Server: prod_billing_srv",
                &["Remote Server", "prod_billing_srv"][..],
            ),
            (
                "Filter: (x = /* outer /* inner\n */ outer */ 1)  Remote:prod_billing_srv",
                &["Remote", "prod_billing_srv"][..],
            ),
            ("Seq Scan on orders /* a\nb */  Remote:prod_billing_srv", &["Remote", "prod_billing_srv"][..]),
            ("Filter: (x = 1)  Remote:=prod_billing_srv", &["Remote", "prod_billing_srv"][..]),
        ] {
            let out = crate::redact::redact_native_in(input, policy);
            for canary in canaries {
                assert!(!out.contains(canary), "{id:?} R42b-T1-C1 leaked {canary} in {out:?} (from {input:?})");
            }
            assert_eq!(crate::redact::redact_native_in(&out, policy), out, "{id:?} not idempotent for {input:?}");
        }
    }

    // PostgreSQL & YugabyteDB: `::` casts and colons inside string literals stay intact.
    for id in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE] {
        let policy = roster.require(&id).unwrap().plan_policy();
        assert_eq!(
            crate::redact::redact_native_in("Filter: (x::text = 'secret:val')", policy),
            "Filter: (x::text = '?')",
            "{id:?} must keep :: cast and mask colon inside string literal"
        );
        let crlf = crate::redact::redact_native_in("Filter: (x = 1)\r\nRemote Server: prod_billing_srv", policy);
        assert!(!crlf.contains("Remote Server") && !crlf.contains("prod_billing_srv"), "{id:?}: {crlf:?}");
        assert!(crlf.contains("Filter: (x = ?)"), "{id:?}: {crlf:?}");
    }

    // MySQL: operator line without `: `, same-line `-> Filter:`, lone `\r`, and no-space `:`.
    let mysql = roster.require(&crate::engine_ids::MYSQL).unwrap().plan_policy();
    for (input, canaries) in [
        (
            "-> Index lookup on orders using ix (k = 'a\nb'  Remote:prod_billing_srv)  (cost=1 rows=1)",
            &["Remote", "prod_billing_srv"][..],
        ),
        (
            "-> Index lookup on orders using ix (k = 'a'  Remote:prod_billing_srv)  (cost=1 rows=1)",
            &["Remote", "prod_billing_srv"][..],
        ),
        (
            "-> Filter: (k = 'a')  Remote Server: prod_billing_srv  (cost=1 rows=1)",
            &["Remote Server", "prod_billing_srv"][..],
        ),
        ("-> Filter: (k = 1)\rRemote Server: prod_billing_srv", &["Remote Server", "prod_billing_srv"][..]),
    ] {
        let out = crate::redact::redact_native_in(input, mysql);
        for canary in canaries {
            assert!(!out.contains(canary), "MySQL R42b-T1-C1 leaked {canary} in {out:?} (from {input:?})");
        }
        assert_eq!(crate::redact::redact_native_in(&out, mysql), out, "MySQL not idempotent for {input:?}");
    }

    // SQLite: operator line without `: `, lone `\r`, BLOOM FILTER no-space `:`, and valid `:id` parameter survival.
    let sqlite = roster.require(&crate::engine_ids::SQLITE).unwrap().plan_policy();
    for (input, canaries) in [
        ("|--SEARCH orders USING INDEX ix (k = 'a\nb'  Remote:prod_secret)", &["Remote", "prod_secret"][..]),
        ("|--SEARCH orders USING INDEX ix (k = 1\rRemote:prod_secret)", &["Remote", "prod_secret"][..]),
        ("|--BLOOM FILTER ON orders (k = 'a'  Remote:prod_secret)", &["Remote", "prod_secret"][..]),
        ("|--SEARCH orders USING INDEX ix (k = 'a'  :prod_secret)", &["prod_secret"][..]),
    ] {
        let out = crate::redact::redact_native_in(input, sqlite);
        for canary in canaries {
            assert!(!out.contains(canary), "SQLite R42b-T1-C1 leaked {canary} in {out:?} (from {input:?})");
        }
        assert_eq!(crate::redact::redact_native_in(&out, sqlite), out, "SQLite not idempotent for {input:?}");
    }
    assert_eq!(
        crate::redact::redact_native_in("|--SEARCH orders USING INDEX ix (k = :id)", sqlite),
        "|--SEARCH orders USING INDEX ix (k = :id)",
        "SQLite must preserve valid :name bind parameter"
    );
}

#[test]
fn round42b_t1_h1_worker_synthetic_clickhouse_qualifiers_and_continuations() {
    let roster = culprit_portable_roster::builtin_roster();

    // 1. PostgreSQL & YugabyteDB: `Worker N:` recurses into single-line redaction on its body,
    //    never passing arbitrary unlisted labels to SQL redaction; DB qualifiers in expressions
    //    are stripped to 2-part relations / 3-part columns; continuation lines refuse labels.
    for id in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE] {
        let policy = roster.require(&id).unwrap().plan_policy();

        for (input, canaries) in [
            ("Worker 0:  Remote Server: prod_billing_srv", &["Remote Server", "prod_billing_srv"][..]),
            ("Worker 0:  Worker 1:  Remote Server: prod_billing_srv", &["Remote Server", "prod_billing_srv"][..]),
            ("Worker 0:  Sort Method: secret_sort_host", &["secret_sort_host"][..]),
            ("Worker 0:  actual time=0.123..1.456 secret=prod_host", &["secret", "prod_host"][..]),
            ("Worker 0:  /* a\nb */  Remote Server: prod_billing_srv", &["Remote Server", "prod_billing_srv"][..]),
        ] {
            let out = crate::redact::redact_native_in(input, policy);
            for canary in canaries {
                assert!(!out.contains(canary), "{id:?} Worker N leaked {canary} in {out:?}");
            }
            assert_eq!(crate::redact::redact_native_in(&out, policy), out, "{id:?} not idempotent for {input:?}");
        }

        for good in [
            "Worker 0:",
            "Worker 0:  Sort Method: quicksort  Memory: 25kB",
            "Worker 0:  Buffers: shared hit=5",
            "Worker 0:  actual time=0.123..1.456 rows=42 loops=1",
        ] {
            assert_eq!(crate::redact::redact_native_in(good, policy), good, "{id:?} valid Worker line should survive");
        }

        let qual = crate::redact::redact_native_in("Filter: (prod_db.public.orders.k = 1)", policy);
        assert!(!qual.contains("prod_db"), "{id:?} leaked DB qualifier in Filter: {qual:?}");
        assert!(qual.contains("public.orders.k = ?"), "{id:?} lost schema.table.col: {qual:?}");
        assert_eq!(
            crate::redact::redact_native_in("Filter: (public.orders.k = 1)", policy),
            "Filter: (public.orders.k = ?)"
        );
        let subq = crate::redact::redact_native_in(
            "Filter: (EXISTS (SELECT 1 FROM prod_db.public.orders WHERE prod_db.public.orders.k = 1))",
            policy,
        );
        assert!(!subq.contains("prod_db"), "{id:?} leaked DB qualifier in subquery: {subq:?}");
        assert!(subq.contains("public.orders") && subq.contains("public.orders.k = ?"), "{id:?}: {subq:?}");

        for (cont, canaries) in [
            ("Filter: (x = 1)\n  AND Remote Server: prod_billing_srv", &["Remote Server", "prod_billing_srv"][..]),
            ("Filter: (x = 1)\n  AND Remote:prod_billing_srv", &["Remote", "prod_billing_srv"][..]),
        ] {
            let out = crate::redact::redact_native_in(cont, policy);
            assert!(out.contains("Filter: (x = ?)"), "{id:?} lost Filter line: {out:?}");
            for canary in canaries {
                assert!(!out.contains(canary), "{id:?} continuation leaked {canary} in {out:?}");
            }
            assert_eq!(crate::redact::redact_native_in(&out, policy), out);
        }
        let cont_qual = crate::redact::redact_native_in("Filter: (x = 1)\n  AND (prod_db.public.orders.y = 2)", policy);
        assert!(!cont_qual.contains("prod_db"), "{id:?} continuation leaked DB qualifier: {cont_qual:?}");
        assert!(cont_qual.contains("public.orders.y = ?"), "{id:?}: {cont_qual:?}");
    }

    // 2. MySQL: closed declared `<...>` synthetic target set; DB qualifiers stripped in expressions;
    //    continuation lines refuse labels.
    let mysql = roster.require(&crate::engine_ids::MYSQL).unwrap().plan_policy();
    for good in [
        "-> Table scan on <temporary>  (cost=1.0 rows=1)",
        "-> Table scan on <union temporary>  (cost=1.0 rows=1)",
        "-> Table scan on <subquery2>  (cost=1.0 rows=1)",
        "-> Table scan on <derived1>  (cost=1.0 rows=1)",
        "-> Table scan on <materialized_subquery>  (cost=1.0 rows=1)",
    ] {
        assert_eq!(crate::redact::redact_native_in(good, mysql), good, "MySQL synthetic target must survive");
    }
    for (bad, canary) in [
        ("-> Table scan on <prod_billing_db_secret_token_42>  (cost=1.0 rows=1)", "prod_billing_db_secret_token_42"),
        ("-> Table scan on <subquery_secret>  (cost=1.0 rows=1)", "subquery_secret"),
        ("-> Table scan on <derived1abc>  (cost=1.0 rows=1)", "derived1abc"),
        ("-> Table scan on <derived>  (cost=1.0 rows=1)", "<derived>"),
    ] {
        let out = crate::redact::redact_native_in(bad, mysql);
        assert!(!out.contains(canary), "MySQL synthetic target leaked {canary} in {out:?}");
        assert_eq!(crate::redact::redact_native_in(&out, mysql), out);
    }

    let mysql_paren = crate::redact::redact_native_in(
        "-> Index lookup on orders using ix (prod_db.orders.k = 1)  (cost=1.0 rows=1)",
        mysql,
    );
    assert!(!mysql_paren.contains("prod_db"), "MySQL paren leaked DB qualifier: {mysql_paren:?}");
    assert!(mysql_paren.contains("orders.k = ?"), "MySQL paren lost table.col: {mysql_paren:?}");
    let mysql_quoted_paren = crate::redact::redact_native_in(
        "-> Index lookup on orders using ix (`prod_db`.`orders`.`k` = 1)  (cost=1.0 rows=1)",
        mysql,
    );
    assert!(!mysql_quoted_paren.contains("prod_db"), "MySQL quoted paren leaked DB qualifier: {mysql_quoted_paren:?}");
    assert!(
        mysql_quoted_paren.contains("`orders`.`k` = ?"),
        "MySQL quoted paren lost table.col: {mysql_quoted_paren:?}"
    );
    let mysql_filter =
        crate::redact::redact_native_in("-> Filter: (prod_db.orders.k = 1 AND o.customer_id = 7)", mysql);
    assert!(!mysql_filter.contains("prod_db"), "MySQL Filter leaked DB qualifier: {mysql_filter:?}");
    assert!(
        mysql_filter.contains("orders.k = ?") && mysql_filter.contains("o.customer_id = ?"),
        "MySQL Filter lost table.col: {mysql_filter:?}"
    );
    for (cont, canaries) in [
        ("-> Filter: (x = 1)\n  AND Remote Server: prod_billing_srv", &["Remote Server", "prod_billing_srv"][..]),
        ("-> Filter: (x = 1)\n  AND Remote:prod_billing_srv", &["Remote", "prod_billing_srv"][..]),
    ] {
        let out = crate::redact::redact_native_in(cont, mysql);
        for canary in canaries {
            assert!(!out.contains(canary), "MySQL continuation leaked {canary} in {out:?}");
        }
        assert_eq!(crate::redact::redact_native_in(&out, mysql), out);
    }

    // 3. SQLite: DB qualifiers stripped inside parenthesized expressions (`ident_keep_parts = 1`).
    let sqlite = roster.require(&crate::engine_ids::SQLITE).unwrap().plan_policy();
    for (input, expected_frag) in [
        ("|--SEARCH orders USING INDEX ix (attached_vault.orders.k = 1)", "orders.k = ?"),
        ("|--BLOOM FILTER ON orders (attached_vault.orders.k = 1)", "orders.k = ?"),
    ] {
        let out = crate::redact::redact_native_in(input, sqlite);
        assert!(!out.contains("attached_vault"), "SQLite paren leaked DB qualifier: {out:?}");
        assert!(out.contains(expected_frag), "SQLite paren lost table.col: {out:?}");
        assert_eq!(crate::redact::redact_native_in(&out, sqlite), out);
    }

    // 4. ClickHouse: `Operator (ident)` echoes table names ONLY on declared table-reading operators,
    //    safe phase descriptions where declared, and `(…)` otherwise; sensitive storage/URL operators
    //    mask their target to `(…)`.
    let ch = roster.require(&crate::engine_ids::CLICKHOUSE).unwrap().plan_policy();
    assert_eq!(
        crate::redact::redact_native_in("ReadFromMergeTree (secret_db.events)", ch),
        "ReadFromMergeTree (events)"
    );
    assert_eq!(crate::redact::redact_native_in("ReadFromTable (secret_db.orders)", ch), "ReadFromTable (orders)");
    assert_eq!(
        crate::redact::redact_native_in("ReadFromMemoryStorage (secret_db.tmp_buf)", ch),
        "ReadFromMemoryStorage (tmp_buf)"
    );
    assert_eq!(crate::redact::redact_native_in("Expression (Before ORDER BY)", ch), "Expression (Before ORDER BY)");
    assert_eq!(crate::redact::redact_native_in("Filter (Where)", ch), "Filter (Where)");
    for (input, expected, canary) in [
        ("Expression (prod_secret_host)", "Expression (…)", "prod_secret_host"),
        ("Filter (internal_cluster_token)", "Filter (…)", "internal_cluster_token"),
        ("ReadFromPreparedSource (secret_source)", "ReadFromPreparedSource (…)", "secret_source"),
        ("ReadFromFile (/var/lib/clickhouse/secret_tenant.csv)", "ReadFromFile (…)", "secret_tenant"),
        ("ReadFromS3 (https://s3.internal/secret-bucket/key.parquet)", "ReadFromS3 (…)", "secret-bucket"),
        ("ReadFromURL (https://secret.internal/feed)", "ReadFromURL (…)", "secret.internal"),
    ] {
        let out = crate::redact::redact_native_in(input, ch);
        assert_eq!(out, expected, "ClickHouse R42b-T1-H1 mismatch for {input:?}");
        assert!(!out.contains(canary), "ClickHouse leaked {canary} in {out:?}");
        assert_eq!(crate::redact::redact_native_in(&out, ch), out);
    }
}

#[test]
fn round43b_c3_adjacent_multiline_spans_stay_disjoint_and_idempotent() {
    let roster = culprit_portable_roster::builtin_roster();

    // 1. All 3 exact R43b-C3 repros must keep adjacent multiline spans disjoint across all 6 engines.
    let repros: &[(&str, &[&str])] = &[
        ("Filter: (x = 'a\nb')\nForeign Scan on prod_db.public.orders /*\n*/", &["prod_db", "Foreign Scan", "orders"]),
        ("Filter: (x = 'a\nb')\nSecretEndpoint prod_billing_srv /*", &["SecretEndpoint", "prod_billing_srv"]),
        ("-> Filter: (k = 'a\nb')\n-> Table scan on prod_db.orders /*\n*/", &["prod_db", "Table scan", "orders"]),
        ("-> Filter: (k = 'a\\'\n)\n-> Table scan on prod_db.orders /*\n*/", &["prod_db", "Table scan"]),
        ("Filter: (x = 'a\nb') /*\nSecretEndpoint prod_billing_srv", &["SecretEndpoint", "prod_billing_srv"]),
    ];

    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        let policy = owner.plan_policy();
        for &(input, canaries) in repros {
            let native_once = crate::redact::redact_native_in(input, policy);
            let native_twice = crate::redact::redact_native_in(&native_once, policy);
            assert_eq!(native_once, native_twice, "{id:?} redact_native_in not idempotent for {input:?}");
            for &canary in canaries {
                assert!(
                    !native_once.contains(canary),
                    "{id:?} redact_native_in leaked {canary} in {native_once:?} (from {input:?})"
                );
            }

            let text_once = culprit_model::plan::redact_text_plan(input, grammar);
            let text_twice = culprit_model::plan::redact_text_plan(&text_once, grammar);
            assert_eq!(text_once, text_twice, "{id:?} redact_text_plan not idempotent for {input:?}");
            for &canary in canaries {
                assert!(
                    !text_once.contains(canary),
                    "{id:?} redact_text_plan leaked {canary} in {text_once:?} (from {input:?})"
                );
            }
        }
    }

    // 2. Exact line-level outcomes on PostgreSQL, YugabyteDB, and MySQL, plus positive controls:
    //    adjacent valid multiline blocks stay separate, while genuinely overlapping spans still merge.
    for id in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE] {
        let policy = roster.require(&id).unwrap().plan_policy();
        assert_eq!(
            crate::redact::redact_native_in(
                "Filter: (x = 'a\nb')\nForeign Scan on prod_db.public.orders /*\n*/",
                policy,
            ),
            "Filter: (x = '?')\n…",
            "{id:?} Repro 1 must keep line 0 Filter and withhold line 2..3 block"
        );
        assert_eq!(
            crate::redact::redact_native_in("Filter: (x = 'a\nb')\nSecretEndpoint prod_billing_srv /*", policy),
            "Filter: (x = '?')\n…",
            "{id:?} Repro 2 must keep line 0 Filter and withhold line 2 unclosed comment"
        );
        assert_eq!(
            crate::redact::redact_native_in("Filter: (x = 'a\nb')\nIndex Cond: (y = 'c\nd')", policy),
            "Filter: (x = '?')\nIndex Cond: (y = '?')",
            "{id:?} adjacent valid multiline labels must both survive independently"
        );
        assert_eq!(
            crate::redact::redact_native_in("Filter: (x = 'a\nb')\nSeq Scan on prod_db.public.orders", policy),
            "Filter: (x = '?')\nSeq Scan on public.orders",
            "{id:?} valid operator line after multiline Filter must strip DB qualifier"
        );
        assert_eq!(
            crate::redact::redact_native_in("Filter: (x = 'a\nb') AND (y = 'c\nd')", policy),
            "Filter: (x = '?') AND (y = '?')",
            "{id:?} overlapping multiline spans on a shared line must merge"
        );
    }

    let mysql = roster.require(&crate::engine_ids::MYSQL).unwrap().plan_policy();
    assert_eq!(
        crate::redact::redact_native_in("-> Filter: (k = 'a\nb')\n-> Table scan on prod_db.orders /*\n*/", mysql,),
        "-> Filter: (k = '?')\n…",
        "MySQL Repro 3 must keep line 0 Filter and withhold line 2..3 block"
    );
    assert_eq!(
        crate::redact::redact_native_in(
            "-> Filter: (k = 'a\nb')\n-> Table scan on prod_db.orders  (cost=1.0 rows=1)",
            mysql,
        ),
        "-> Filter: (k = '?')\n-> Table scan on orders  (cost=1.0 rows=1)",
        "MySQL operator line after multiline Filter must strip DB qualifier"
    );
}

#[test]
fn property_text_and_native_plan_redaction_is_idempotent_over_adversarial_corpus() {
    let roster = culprit_portable_roster::builtin_roster();

    // Whole adversarial corpus covering single-line, multi-line, adjacent/overlapping spans,
    // unclosed quotes/comments/dollar quotes, lone CR/CRLF, Worker N, synthetic targets,
    // ClickHouse operators, SQLite params/OpaqueText, measures, trailing figures, continuations,
    // JSON plans, and Showplan XML / refusal markers.
    let corpus: &[&str] = &[
        "",
        "…",
        "Seq Scan on prod_db.public.orders o  (cost=0.00..1.00 rows=10 width=4)",
        "Foreign Scan on prod_db.public.orders /*\n*/",
        "Filter: (x = 'a\nb')",
        "Filter: (x = 'a\nb')\nForeign Scan on prod_db.public.orders /*\n*/",
        "Filter: (x = 'a\nb')\nSecretEndpoint prod_billing_srv /*",
        "Filter: (x = 'a\nb')\nIndex Cond: (y = 'c\nd')",
        "Filter: (x = 'a\nb') AND (y = 'c\nd')",
        "Filter: (x = 'line1\nCANARY_ML_UNCLOSED",
        "Filter: (x = /* line1\nCANARY_ML_COMMENT */ 1)",
        "Filter: (x = /* line1\nCANARY_ML_COMMENT_UNCLOSED",
        "Filter: (x = $$line1\nCANARY_ML_DOLLAR$$)",
        "Filter: (x = $$line1\nCANARY_ML_DOLLAR_OPEN",
        "Filter: (x = 1)\rRemote Server: prod_billing_srv",
        "Filter: (x = 1)\r\nRemote Server: prod_billing_srv",
        "Filter: (x = 'a')  Remote Server: prod_billing_srv",
        "Filter: (x = 'a')  Remote Server: prod_billing_srv /*\nend */",
        "Filter: (x = /* outer /* inner\n */ outer */ 1)  Remote:prod_billing_srv",
        "Seq Scan on orders /* a\nb */  Remote Server: prod_billing_srv",
        "Seq Scan on orders /* a\nb */  Remote:prod_billing_srv",
        "Filter: (x = 1)  Remote:=prod_billing_srv",
        "Filter: (x::text = 'secret:val')",
        "Filter: (prod_db.public.orders.k = 1)\n  AND (prod_db.public.orders.y = 2)",
        "Filter: (x = 1)\n  AND Remote Server: prod_billing_srv",
        "Worker 0:",
        "Worker 0:  Sort Method: quicksort  Memory: 25kB",
        "Worker 0:  actual time=0.123..1.456 rows=42 loops=1",
        "Worker 0:  Remote Server: prod_billing_srv",
        "Worker 0:  Worker 1:  Remote Server: prod_billing_srv",
        "Worker 0:  /* a\nb */  Remote Server: prod_billing_srv",
        "-> Filter: (k = 'a\nb')\n-> Table scan on prod_db.orders /*\n*/",
        "-> Table scan on <temporary>  (cost=1.0 rows=1)",
        "-> Table scan on <derived1>  (cost=1.0 rows=1)",
        "-> Table scan on <prod_billing_srv>  (cost=1.0 rows=1)",
        "-> Index lookup on prod_db.orders using ix (prod_db.orders.k = 'a\nb')  (cost=1.0 rows=1)",
        "-> Index lookup on orders using ix (k = 'a\nb'  Remote:prod_billing_srv)  (cost=1 rows=1)",
        "-> Filter: (k = 'a')  Remote Server: prod_billing_srv  (cost=1 rows=1)",
        "|--SEARCH orders USING INDEX ix (k = :id)",
        "|--SEARCH orders USING INDEX ix (attached_vault.orders.k = 'a\nb')",
        "|--SEARCH orders USING INDEX ix (k = 'a\nb'  Remote:prod_secret)",
        "|--BLOOM FILTER ON orders (k = 'a'  Remote:prod_secret)",
        "ReadFromMergeTree (prod_db.events)",
        "Expression (Before ORDER BY)",
        "Expression (prod_billing_srv)",
        "ReadFromS3 (https://s3.internal/prod_billing_srv/file.parquet)",
        "ReadFromFile (/var/lib/clickhouse/prod_billing_srv.csv)",
        "Planning Time: 0.2 ms\nBuffers: shared hit=10 read=2\nSort Method: quicksort  Memory: 25kB",
        "Options: user_token=CANARY_OPT",
        "Seq Scan on orders (cost=0.00..1.00\tsecret=CANARY_FIG)",
        r#"{"Plan":{"Node Type":"Index Scan","Index Name":"14_sensor_readings_pkey","Relation Name":"prod_db.public.orders","Filter":"(x = 'CANARY_JSON')"}}"#,
        "<!-- Culprit could not safely redact this XML plan. -->",
        "<!-- CANARY_COMMENT -->",
        r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT * FROM orders WHERE ssn = 'CANARY_XML'"/></Statements></Batch></BatchSequence></ShowPlanXML>"#,
    ];

    // Building blocks combined pairwise with `\n`, `\r\n`, and `\r` to systematically exercise
    // line boundaries, adjacent multiline spans, continuations, and unclosed delimiters.
    let blocks: &[&str] = &[
        "Seq Scan on prod_db.public.orders  (cost=0.00..1.00 rows=1 width=4)",
        "Filter: (x = 'a\nb')",
        "Index Cond: (y = 'c\nd')",
        "Foreign Scan on prod_db.public.orders /*\n*/",
        "SecretEndpoint prod_billing_srv /*",
        "-> Filter: (k = 'a\nb')",
        "-> Table scan on prod_db.orders /*\n*/",
        "Remote Server: prod_billing_srv",
        "  AND (prod_db.public.orders.z = 1)",
        "  AND Remote Server: prod_billing_srv",
        "Worker 0:  Remote Server: prod_billing_srv",
        "Filter: (x = 'unclosed",
    ];
    let seps = ["\n", "\r\n", "\r"];

    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        let policy = owner.plan_policy();

        for &sample in corpus {
            let native_once = crate::redact::redact_native_in(sample, policy);
            let native_twice = crate::redact::redact_native_in(&native_once, policy);
            assert_eq!(
                native_once, native_twice,
                "{id:?} redact_native_in not idempotent for corpus sample {sample:?}"
            );

            if !sample.trim_start().starts_with(['{', '[', '<']) {
                let text_once = culprit_model::plan::redact_text_plan(sample, grammar);
                let text_twice = culprit_model::plan::redact_text_plan(&text_once, grammar);
                assert_eq!(
                    text_once, text_twice,
                    "{id:?} redact_text_plan not idempotent for corpus sample {sample:?}"
                );
            }
        }

        for &a in blocks {
            for &b in blocks {
                for &sep in &seps {
                    let combined = format!("{a}{sep}{b}");
                    let native_once = crate::redact::redact_native_in(&combined, policy);
                    let native_twice = crate::redact::redact_native_in(&native_once, policy);
                    assert_eq!(
                        native_once, native_twice,
                        "{id:?} redact_native_in not idempotent for combined {combined:?}"
                    );
                    assert!(
                        !native_once.contains("prod_billing_srv") && !native_once.contains("SecretEndpoint"),
                        "{id:?} redact_native_in leaked canary in {native_once:?} (from {combined:?})"
                    );
                    assert!(
                        !native_once.contains("prod_db"),
                        "{id:?} redact_native_in leaked prod_db in {native_once:?} (from {combined:?})"
                    );

                    let text_once = culprit_model::plan::redact_text_plan(&combined, grammar);
                    let text_twice = culprit_model::plan::redact_text_plan(&text_once, grammar);
                    assert_eq!(
                        text_once, text_twice,
                        "{id:?} redact_text_plan not idempotent for combined {combined:?}"
                    );
                    assert!(
                        !text_once.contains("prod_billing_srv") && !text_once.contains("SecretEndpoint"),
                        "{id:?} redact_text_plan leaked canary in {text_once:?} (from {combined:?})"
                    );
                }
            }
        }
    }
}

#[test]
fn round43b_h6_h7_position_decides_digit_leading_plan_names_and_masks_numbers_in_expressions() {
    use culprit_model::plan::{
        NodeKind, PlanFacts, PlanKind, PlanNode, PlanNodeFacts, PlanNodeNames, PortablePlan, SqlIdent,
    };

    let roster = culprit_portable_roster::builtin_roster();

    // 1. In expression text, EVERY unquoted digit-leading token is a number and is masked whole
    //    together with all attached word characters on all 6 engines (all R43b-H6/H7 repros).
    let expr_repros: &[&str] = &[
        "1_000e5",
        "4111_1111_1111_1111e0",
        "0_xDEADBEEF",
        "123_45_6789_x",
        "12345_secret",
        "1_000_000_ms",
        "0x_DEADBEEF",
        "0b_1010",
        "0o_755",
        "00xDEADBEEF",
        "1e5f",
        "1e5d",
        "100ms",
        "100MB",
        "100px",
        "41d4",
        "550e840a",
        "4111111111111111a",
        "1e10",
        "5E3",
        "0xDEADBEEF",
        "0xDEAD_BEEF",
        "0x1Ap2",
        "0b1010",
        "0o755",
        "0o999",
        "14_sensor_readings_pkey",
        "2026orders",
    ];

    let max_valid_digit_name = format!("14_{}", "a".repeat(125));
    assert_eq!(max_valid_digit_name.len(), 128);
    let overlong_digit_name = format!("14_{}", "a".repeat(126));
    assert_eq!(overlong_digit_name.len(), 129);

    for owner in roster.engines() {
        let id = owner.id();
        let grammar = owner.grammar();
        let policy = owner.plan_policy();
        let op = policy.plan_profile().plan_operators[0];

        for &tok in expr_repros {
            let expr = format!("(x = {tok})");
            let redacted_expr = culprit_model::plan::redact_plan_expression_for_grammar(&expr, grammar);
            assert_eq!(redacted_expr, "(x = ?)", "{id:?} expression leaked {tok:?}: {redacted_expr:?}");

            let filter_line = format!("Filter: (x = {tok})");
            let redacted_text = culprit_model::plan::redact_text_plan(&filter_line, grammar);
            assert_eq!(redacted_text, "Filter: (x = ?)", "{id:?} text plan leaked {tok:?}: {redacted_text:?}");

            let redacted_native = crate::redact::redact_native_in(&filter_line, policy);
            assert!(
                !redacted_native.contains(tok),
                "{id:?} redact_native_in Filter leaked {tok:?}: {redacted_native:?}"
            );

            let json_plan = format!(r#"{{"Plan":{{"Node Type":"Seq Scan","Filter":"(x = {tok})"}}}}"#);
            let redacted_json = crate::redact::redact_native_in(&json_plan, policy);
            assert!(
                !redacted_json.contains(tok),
                "{id:?} redact_native_in JSON Filter leaked {tok:?}: {redacted_json:?}"
            );
        }

        // 2. Non-slot positions must ALWAYS withhold/mask digit-leading tokens on every engine.
        for non_slot in [
            "Remote Server: 14_sensor_readings_pkey",
            "Seq Scan on orders o 14_sensor_readings_pkey",
            "-> Table scan on orders 14_sensor_readings_pkey  (cost=1.0 rows=1)",
            "|--SEARCH orders 14_sensor_readings_pkey",
            "Expression (14_sensor_readings_pkey)",
            r#"{"Plan":{"Node Type":"Seq Scan","Secret":"14_sensor_readings_pkey"}}"#,
        ] {
            let out = crate::redact::redact_native_in(non_slot, policy);
            assert!(
                !out.contains("14_sensor_readings_pkey"),
                "{id:?} non-slot position leaked digit-leading token in {out:?} (from {non_slot:?})"
            );
            assert_eq!(crate::redact::redact_native_in(&out, policy), out);
        }

        // 3. In a closed name slot, position decides: single bounded identifier tokens with at
        //    least one letter survive on every engine, while tokens over 128 chars are withheld.
        let make_slot_plan = |index: &str| PortablePlan {
            engine: id.clone(),
            kind: PlanKind::Estimated,
            statement: None,
            total_cost: 1.0,
            root: PlanNode {
                id: 1,
                names: PlanNodeNames { index: SqlIdent::new(index).ok(), ..Default::default() },
                op: op.into(),
                kind: NodeKind::Seek,
                detail: None,
                object: None,
                index: Some(index.into()),
                seek_predicate: None,
                predicate: None,
                est_rows: 1.0,
                est_executions: 1.0,
                act_rows: None,
                act_executions: None,
                rows_read: None,
                table_rows: None,
                subtree_cost: 1.0,
                self_cost: 1.0,
                act_time_ms: None,
                runtime: None,
                warnings: vec![],
                props: culprit_model::Properties::new(),
                facts: PlanNodeFacts::default(),
                children: vec![],
            },
            warnings: vec![],
            index_hints: vec![],
            props: culprit_model::Properties::new(),
            facts: PlanFacts::default(),
            raw: None,
            insights: None,
            view: None,
        };

        for kept in ["14_sensor_readings_pkey", "2026orders", "1a", "42idx", "1e10", "0xDEADBEEF", "0b1010", "0o755"] {
            let redacted = culprit_plans::redact::redact_portable_plan(&make_slot_plan(kept), policy, None);
            assert_eq!(redacted.root.index.as_deref(), Some(kept), "{id:?} name slot must keep {kept:?}");
            assert_eq!(
                redacted.root.names.index.as_ref().map(SqlIdent::as_str),
                Some(kept),
                "{id:?} names.index slot must keep {kept:?}"
            );
        }

        let at_limit =
            culprit_plans::redact::redact_portable_plan(&make_slot_plan(&max_valid_digit_name), policy, None);
        assert_eq!(
            at_limit.root.index.as_deref(),
            Some(max_valid_digit_name.as_str()),
            "{id:?} 128-char digit-leading name slot token must be kept"
        );
        assert_eq!(
            at_limit.root.names.index.as_ref().map(SqlIdent::as_str),
            Some(max_valid_digit_name.as_str()),
            "{id:?} 128-char digit-leading names.index token must be kept"
        );

        let over_limit =
            culprit_plans::redact::redact_portable_plan(&make_slot_plan(&overlong_digit_name), policy, None);
        assert_eq!(over_limit.root.index, None, "{id:?} 129-char digit-leading name slot token must be withheld");
        assert_eq!(
            over_limit.root.names.index, None,
            "{id:?} 129-char digit-leading names.index token must be withheld"
        );
    }

    // 4. Operator-line name slots keep digit-leading names while masking numbers in adjacent expressions.
    let pg = roster.require(&crate::engine_ids::POSTGRES).unwrap().plan_policy();
    assert_eq!(
        crate::redact::redact_native_in(
            "Index Scan using 14_sensor_readings_pkey on _hyper_1_14_chunk  (cost=0.28..329.24 rows=7681 width=20)",
            pg,
        ),
        "Index Scan using 14_sensor_readings_pkey on _hyper_1_14_chunk  (cost=0.28..329.24 rows=7681 width=20)"
    );
    let mysql = roster.require(&crate::engine_ids::MYSQL).unwrap().plan_policy();
    assert_eq!(
        crate::redact::redact_native_in(
            "-> Index lookup on prod_db.2026orders using 14_sensor_readings_pkey (k = 1_000e5)  (cost=1.0 rows=1)",
            mysql,
        ),
        "-> Index lookup on 2026orders using 14_sensor_readings_pkey (k = ?)  (cost=1.0 rows=1)"
    );
    let sqlite = roster.require(&crate::engine_ids::SQLITE).unwrap().plan_policy();
    assert_eq!(
        crate::redact::redact_native_in(
            "|--SEARCH attached_vault.2026orders USING INDEX 14_sensor_readings_pkey (k = 100ms)",
            sqlite,
        ),
        "|--SEARCH 2026orders USING INDEX 14_sensor_readings_pkey (k = ?)"
    );
    let ch = roster.require(&crate::engine_ids::CLICKHOUSE).unwrap().plan_policy();
    assert_eq!(
        crate::redact::redact_native_in("ReadFromMergeTree (prod_db.14_sensor_readings_pkey)", ch),
        "ReadFromMergeTree (14_sensor_readings_pkey)"
    );

    // 5. TimescaleDB compare scenario (`timescale-index.json` vs `timescale-scan.json`) stays restored.
    let timescale_index_json = r#"[{"Plan":{"Node Type":"Limit","Parallel Aware":false,"Async Capable":false,"Startup Cost":0.28,"Total Cost":1.14,"Plan Rows":20,"Plan Width":20,"Actual Startup Time":0.026,"Actual Total Time":0.031,"Actual Rows":20,"Actual Loops":1,"Plans":[{"Node Type":"Index Scan","Parent Relationship":"Outer","Parallel Aware":false,"Async Capable":false,"Scan Direction":"Backward","Index Name":"14_sensor_readings_pkey","Relation Name":"_hyper_1_14_chunk","Alias":"_hyper_1_14_chunk","Startup Cost":0.28,"Total Cost":329.24,"Plan Rows":7681,"Plan Width":20,"Actual Startup Time":0.025,"Actual Total Time":0.029,"Actual Rows":20,"Actual Loops":1}]},"Planning Time":1.601,"Triggers":[],"Execution Time":0.077}]"#;
    let timescale_scan_json = r#"[{"Plan":{"Node Type":"Limit","Parallel Aware":false,"Async Capable":false,"Startup Cost":452.20,"Total Cost":452.25,"Plan Rows":20,"Plan Width":20,"Actual Startup Time":2.089,"Actual Total Time":2.091,"Actual Rows":20,"Actual Loops":1,"Plans":[{"Node Type":"Sort","Parent Relationship":"Outer","Parallel Aware":false,"Async Capable":false,"Startup Cost":452.20,"Total Cost":471.40,"Plan Rows":7681,"Plan Width":20,"Actual Startup Time":2.088,"Actual Total Time":2.089,"Actual Rows":20,"Actual Loops":1,"Sort Key":["_hyper_1_14_chunk.observed_at DESC"],"Sort Method":"top-N heapsort","Sort Space Used":27,"Sort Space Type":"Memory","Plans":[{"Node Type":"Seq Scan","Parent Relationship":"Outer","Parallel Aware":false,"Async Capable":false,"Relation Name":"_hyper_1_14_chunk","Alias":"_hyper_1_14_chunk","Startup Cost":0.00,"Total Cost":247.81,"Plan Rows":7681,"Plan Width":20,"Actual Startup Time":0.004,"Actual Total Time":1.274,"Actual Rows":7681,"Actual Loops":1}]}]},"Planning Time":1.247,"Triggers":[],"Execution Time":2.118}]"#;

    let redacted_native_index = crate::redact::redact_native_in(timescale_index_json, pg);
    assert!(
        redacted_native_index.contains("14_sensor_readings_pkey"),
        "TimescaleDB native JSON redaction lost 14_sensor_readings_pkey: {redacted_native_index}"
    );
    let scope = crate::analysis::plan_presentation::scope(&roster);
    let index_plan = culprit_plans::read_plan_in(
        timescale_index_json,
        culprit_plans::PlanSource::Hint(&crate::engine_ids::POSTGRES),
        true,
        scope,
        |_, _| {},
    )
    .unwrap();
    let scan_plan = culprit_plans::read_plan_in(
        timescale_scan_json,
        culprit_plans::PlanSource::Hint(&crate::engine_ids::POSTGRES),
        true,
        scope,
        |_, _| {},
    )
    .unwrap();
    let redacted_index_plan = culprit_plans::redact_plan_in(&index_plan, scope).unwrap();
    assert_eq!(redacted_index_plan.portable().root.children[0].index.as_deref(), Some("14_sensor_readings_pkey"));
    assert_eq!(
        redacted_index_plan.portable().root.children[0].names.index.as_ref().map(SqlIdent::as_str),
        Some("14_sensor_readings_pkey")
    );
    let diff = culprit_plans::compare_in(
        (&index_plan, "Chunk index scan"),
        (&scan_plan, "Chunk scan and sort"),
        culprit_plans::CompareCatalogs::default(),
        scope,
    )
    .unwrap();
    assert!(!diff.changes.is_empty(), "TimescaleDB compare scenario must report distinct plans");
    let diff_json = serde_json::to_string(&diff).unwrap();
    assert!(
        diff_json.contains("14_sensor_readings_pkey"),
        "TimescaleDB compare diff lost 14_sensor_readings_pkey: {diff_json}"
    );
}

#[test]
fn json_query_text_uses_statement_rules_and_refuses_duplicate_members() {
    let roster = culprit_portable_roster::builtin_roster();
    for owner in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE, crate::engine_ids::MYSQL] {
        let policy = roster.require(&owner).unwrap().plan_policy();
        let original = r#"{"Query Text":"CREATE USER private_login IDENTIFIED BY 'private_password'","query":"private_request private_host","Plan":{"Filter":"customer_id = 31"}}"#;
        let public = crate::redact::redact_native_in(original, policy);
        let parsed = serde_json::from_str::<serde_json::Value>(&public).unwrap();
        assert!(!public.contains("private_"));
        assert_eq!(parsed["query"], "…");
        assert_eq!(crate::redact::redact_native_in(&public, policy), public);
        let duplicate = r#"{"query":"SELECT 1","qu\u0065ry":"SELECT 2"}"#;
        assert_eq!(crate::redact::redact_native_in(duplicate, policy), "…");
    }
}

#[test]
fn metric_keys_use_only_their_native_value_grammar() {
    let roster = culprit_portable_roster::builtin_roster();
    let pg = roster.require(&crate::engine_ids::POSTGRES).unwrap().plan_policy();
    let original = serde_json::json!({"Plan":{
        "Plan Rows": -987654321,
        "Total Cost": "8kB",
        "Actual Rows": true,
        "Startup Cost": "yes",
        "Plan Width": 4.5,
        "Actual Loops": 9,
        "Actual Startup Time": "2.5 ms",
        "Peak Memory Usage": "8kB",
        "Actual Total Time": "1GB",
        "Plans": [{"Plan Rows":123,"Total Cost":1.25}]
    }});
    let public = crate::redact::redact_native_in(&original.to_string(), pg);
    let parsed = serde_json::from_str::<serde_json::Value>(&public).unwrap();
    let plan = &parsed["Plan"];
    for field in ["Plan Rows", "Total Cost", "Actual Rows", "Startup Cost", "Plan Width", "Actual Total Time"] {
        assert_eq!(plan[field], "…", "{field}");
    }
    assert_eq!(plan["Actual Loops"], 9);
    assert_eq!(plan["Actual Startup Time"], "2.5 ms");
    assert_eq!(plan["Peak Memory Usage"], "8kB");
    assert_eq!(plan["Plans"][0]["Plan Rows"], 123);
    assert_eq!(plan["Plans"][0]["Total Cost"], 1.25);
    assert_eq!(crate::redact::redact_native_in(&public, pg), public);

    let mysql = roster.require(&crate::engine_ids::MYSQL).unwrap().plan_policy();
    let original = r#"{"filtered":"70%","r_filtered":"900%","data_read_per_join":"106M","read_cost":"100%"}"#;
    let public = crate::redact::redact_native_in(original, mysql);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&public).unwrap(),
        serde_json::json!({
            "filtered":"70%","r_filtered":"…","data_read_per_join":"106M","read_cost":"…"
        })
    );
}

#[test]
fn operator_descriptions_require_known_owners_and_product_ids_require_known_operators() {
    let roster = culprit_portable_roster::builtin_roster();
    let policy = roster.require(&crate::engine_ids::CLICKHOUSE).unwrap().plan_policy();
    let original = serde_json::json!({"Root":"SECRET_TENANT_ACME_1","Nodes":[
        {"NodeType":"ReadFromRemote", "Description":"prod-shard.internal:9000, secret_db.events","NodeId":"ReadFromRemote_4"},
        {"Node Type":"ReadFromS3", "Description":"s3://secret_host/path"},
        {"NodeType":"ReadFromFile", "Description":"secret_file"},
        {"NodeType":"ReadFromMergeTree", "Description":"secret_db.events"},
        {"NodeType":"Expression", "Description":"Before ORDER BY"},
        {"NodeType":"ReadFromRemote", "Node Type":"ReadFromMergeTree", "Description":"unproven_host"},
        {"NodeType":"Sorting", "NodeId":"-7","Children":["ReadFromRemote_4","1","unknown_42"]}
    ]});
    let public = crate::redact::redact_native_in(&original.to_string(), policy);
    let parsed = serde_json::from_str::<serde_json::Value>(&public).unwrap();
    assert_eq!(parsed["Root"], "…");
    for i in [0, 1, 2, 5] {
        assert_eq!(parsed["Nodes"][i]["Description"], "…");
    }
    assert_eq!(parsed["Nodes"][0]["NodeId"], "ReadFromRemote_4");
    assert_eq!(parsed["Nodes"][3]["Description"], "events");
    assert_eq!(parsed["Nodes"][4]["Description"], "Before ORDER BY");
    assert_eq!(parsed["Nodes"][6]["NodeId"], "-7");
    assert_eq!(parsed["Nodes"][6]["Children"], serde_json::json!(["ReadFromRemote_4", "1", "…"]));
    assert_eq!(crate::redact::redact_native_in(&public, policy), public);
}

#[test]
fn undeclared_native_plan_keys_drop_at_every_depth() {
    let roster = culprit_portable_roster::builtin_roster();
    let policy = roster.require(&crate::engine_ids::POSTGRES).unwrap().plan_policy();
    let original = r#"[{"Plan":{"Node Type":"Seq Scan","app.secret_token":"x","prod-db.internal":1,"Plans":[{"Node Type":"Sort","host=private":false}]},"api-key":"secret"}]"#;
    let public = crate::redact::redact_native_in(original, policy);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&public).unwrap(),
        serde_json::json!([{"Plan":{"Node Type":"Seq Scan","Plans":[{"Node Type":"Sort"}]}}])
    );
    assert_eq!(crate::redact::redact_native_in(&public, policy), public);
}

#[test]
fn round43b_h4_h5_sqlite_opaque_text_and_strict_ascii_colon_params() {
    let roster = culprit_portable_roster::builtin_roster();
    let sqlite = roster.require(&crate::engine_ids::SQLITE).unwrap().plan_policy();
    let sqlite_grammar = roster.require(&crate::engine_ids::SQLITE).unwrap().grammar();

    for (input, canaries) in [
        (
            "|--SEARCH orders USING INDEX ix (k = 1  Remote:host(prod) prod_billing_srv)",
            &["Remote", "host", "prod_billing_srv"][..],
        ),
        ("|--SEARCH orders USING INDEX ix (k = :host(prod))", &["host", "prod"][..]),
        ("|--SEARCH orders USING INDEX ix (k = :user@prod_billing_srv)", &["user", "prod_billing_srv"][..]),
        ("|--SEARCH orders USING INDEX ix (k = :a#prod_secret)", &["prod_secret"][..]),
        ("|--SEARCH orders USING INDEX ix (k = :a$prod_secret)", &["prod_secret"][..]),
        ("|--SEARCH orders USING INDEX ix (k = :α_prod_secret)", &["α", "prod_secret"][..]),
        ("|--SEARCH orders USING INDEX ix (k = 1; :prod_secret)", &["prod_secret"][..]),
        ("|--SEARCH orders USING INDEX ix (k = 1; AND :prod_secret)", &["prod_secret"][..]),
        ("|--SEARCH orders USING INDEX ix (k = :id(prod secret))", &["prod", "secret"][..]),
        ("|--SEARCH orders USING INDEX ix (k = :1bad)", &["1bad"][..]),
    ] {
        let out = crate::redact::redact_native_in(input, sqlite);
        assert_eq!(out, "…", "SQLite must withhold disallowed colon/OpaqueText line {input:?}, got {out:?}");
        for &canary in canaries {
            assert!(!out.contains(canary), "SQLite leaked {canary} in {out:?}");
        }
        assert_eq!(crate::redact::redact_native_in(&out, sqlite), out);

        let filter_variant = format!("Filter: ({})", input.split_once('(').unwrap().1);
        let text_out = culprit_model::plan::redact_text_plan(&filter_variant, sqlite_grammar);
        assert_eq!(text_out, "…", "SQLite redact_text_plan must withhold {filter_variant:?}, got {text_out:?}");
    }

    // SQLite keeps only the declared S4 forms, including numbered dollar parameters.
    for good in [
        "|--SEARCH orders USING INDEX ix (k = :id)",
        "|--SEARCH orders USING INDEX ix (k = :_user_id_2)",
        "|--SEARCH orders USING INDEX ix (k = ?)",
        "|--SEARCH orders USING INDEX ix (k = @p1)",
        "|--SEARCH orders USING INDEX ix (k = $1)",
    ] {
        assert_eq!(crate::redact::redact_native_in(good, sqlite), good, "SQLite valid param must survive: {good}");
    }
    let named = crate::redact::redact_native_in("|--SEARCH orders USING INDEX ix (k = $p1)", sqlite);
    assert_eq!(named, "|--SEARCH orders USING INDEX ix (k = ?)");
    assert_eq!(crate::redact::redact_native_in(&named, sqlite), named);
    let qnum = crate::redact::redact_native_in("|--SEARCH orders USING INDEX ix (k = ?1)", sqlite);
    assert!(qnum.starts_with("|--SEARCH orders USING INDEX ix (k = ?"), "SQLite ?1 must not withhold: {qnum:?}");
    assert_eq!(crate::redact::redact_native_in(&qnum, sqlite), qnum);
}

fn assert_separator_splits_text_plan(sep: char, label: &str) {
    let roster = culprit_portable_roster::builtin_roster();

    let op_tail = format!("Seq Scan on orders{sep}prod_billing_srv");
    let label_split = format!("Filter: (x = 1){sep}Remote Server: prod_billing_srv");
    let ml_quote = format!("Filter: (x = 'a{sep}CANARY_SEP_SECRET')");
    let ml_comment = format!("Seq Scan on orders /* a{sep}b */  Remote Server: prod_billing_srv");

    for owner in roster.engines() {
        let id = owner.id();
        let policy = owner.plan_policy();
        let grammar = owner.grammar();

        for (case, input, canaries) in [
            ("op_tail", op_tail.as_str(), &["prod_billing_srv"][..]),
            ("label_split", label_split.as_str(), &["Remote Server", "prod_billing_srv"][..]),
            ("ml_quote", ml_quote.as_str(), &["CANARY_SEP_SECRET"][..]),
            ("ml_comment", ml_comment.as_str(), &["Remote Server", "prod_billing_srv"][..]),
        ] {
            let native = crate::redact::redact_native_in(input, policy);
            for &canary in canaries {
                assert!(!native.contains(canary), "{id:?} {label} {case} native leaked {canary}: {native:?}");
            }
            assert!(!native.contains(sep), "{id:?} {label} {case} native kept separator {sep:?}: {native:?}");
            assert_eq!(
                crate::redact::redact_native_in(&native, policy),
                native,
                "{id:?} {label} {case} native not idempotent"
            );

            let text = culprit_model::plan::redact_text_plan(input, grammar);
            for &canary in canaries {
                assert!(!text.contains(canary), "{id:?} {label} {case} text leaked {canary}: {text:?}");
            }
            assert!(!text.contains(sep), "{id:?} {label} {case} text kept separator {sep:?}: {text:?}");
            assert_eq!(
                culprit_model::plan::redact_text_plan(&text, grammar),
                text,
                "{id:?} {label} {case} text not idempotent"
            );
        }

        if id == crate::engine_ids::POSTGRES || id == crate::engine_ids::YUGABYTE {
            assert_eq!(
                crate::redact::redact_native_in(&op_tail, policy),
                "Seq Scan on orders\n…",
                "{id:?} {label} must split operator line from trailing piece"
            );
            assert_eq!(
                crate::redact::redact_native_in(&label_split, policy),
                "Filter: (x = ?)\n…",
                "{id:?} {label} must split known label from unlisted label"
            );
            let q = crate::redact::redact_native_in(&ml_quote, policy);
            if sep == '\0' {
                assert!(matches!(q.as_str(), "Filter: …" | "…"), "{id:?} {label} NUL in quote must withhold: {q:?}");
            } else {
                assert_eq!(q, "Filter: (x = '?')", "{id:?} {label} multiline quote must mask cleanly");
            }
        }
    }

    let mysql = roster.require(&crate::engine_ids::MYSQL).unwrap().plan_policy();
    assert_eq!(
        crate::redact::redact_native_in(&format!("-> Table scan on orders{sep}prod_billing_srv"), mysql),
        "-> Table scan on orders\n…",
        "MySQL {label} must split operator line"
    );
    let sqlite = roster.require(&crate::engine_ids::SQLITE).unwrap().plan_policy();
    assert_eq!(
        crate::redact::redact_native_in(&format!("|--SCAN orders{sep}prod_billing_srv"), sqlite),
        "|--SCAN orders\n…",
        "SQLite {label} must split operator line"
    );
    let ch = roster.require(&crate::engine_ids::CLICKHOUSE).unwrap().plan_policy();
    assert_eq!(
        crate::redact::redact_native_in(&format!("ReadFromMergeTree (orders){sep}prod_billing_srv"), ch),
        "ReadFromMergeTree (orders)\n…",
        "ClickHouse {label} must split operator line"
    );
}

#[test]
fn round43b_m2_splits_line_separator_u2028_like_line_break() {
    assert_separator_splits_text_plan('\u{2028}', "U+2028");
}

#[test]
fn round43b_m2_splits_paragraph_separator_u2029_like_line_break() {
    assert_separator_splits_text_plan('\u{2029}', "U+2029");
}

#[test]
fn round43b_m2_splits_next_line_u0085_like_line_break() {
    assert_separator_splits_text_plan('\u{0085}', "U+0085");
}

#[test]
fn round43b_m2_splits_vertical_tab_vt_like_line_break() {
    assert_separator_splits_text_plan('\x0b', "VT");
}

#[test]
fn round43b_m2_splits_form_feed_ff_like_line_break() {
    assert_separator_splits_text_plan('\x0c', "FF");
}

#[test]
fn round43b_m2_splits_nul_like_line_break() {
    assert_separator_splits_text_plan('\0', "NUL");
}

#[test]
fn round44a_h3_h4_qualifier_cutting_matrix_across_all_positions_quotes_comments_and_engines() {
    use culprit_model::plan::{NodeKind, PlanFacts, PlanKind, PlanNode, PlanNodeFacts, PlanNodeNames, PortablePlan};

    let roster = culprit_portable_roster::builtin_roster();

    for owner in roster.engines() {
        let id = owner.id();
        let policy = owner.plan_policy();
        let grammar = owner.grammar();
        let keep = policy.plan_ident_keep_parts();
        let op = policy.plan_profile().plan_operators[0];

        for comment_mode in ["none", "block", "line"] {
            let cm = match comment_mode {
                "none" => "",
                "block" => "/*c*/",
                "line" => "-- c\n",
                _ => unreachable!(),
            };
            let sep = match comment_mode {
                "none" => ".",
                "block" => "/*c*/./*c*/",
                "line" => "-- c\n.-- c\n",
                _ => unreachable!(),
            };

            for quote_mode in ["bare", "double_quote", "native_quote", "mixed_double_quote"] {
                let q = |ident: &str| -> String {
                    match quote_mode {
                        "bare" => ident.to_owned(),
                        "double_quote" => format!("\"{ident}\""),
                        "native_quote" => grammar.quote_strict(ident).unwrap(),
                        "mixed_double_quote" => {
                            if ident == "orders" || ident == "k" || ident == "my_type" || ident == "my_fn" {
                                format!("\"{ident}\"")
                            } else {
                                ident.to_owned()
                            }
                        }
                        _ => unreachable!(),
                    }
                };
                let join = |parts: &[&str]| -> String { parts.iter().map(|p| q(p)).collect::<Vec<_>>().join(sep) };

                let rel =
                    if keep >= 2 { join(&["canary_db", "public", "orders"]) } else { join(&["canary_db", "orders"]) };
                let over_rel = if keep >= 2 {
                    join(&["srv_a", "cat_b", "canary_db", "public", "orders"])
                } else {
                    join(&["srv_a", "cat_b", "canary_db", "orders"])
                };
                let ty =
                    if keep >= 2 { join(&["canary_db", "public", "my_type"]) } else { join(&["canary_db", "my_type"]) };
                let fun =
                    if keep >= 2 { join(&["canary_db", "public", "my_fn"]) } else { join(&["canary_db", "my_fn"]) };
                let col = if keep >= 2 {
                    join(&["canary_db", "public", "orders", "k"])
                } else {
                    join(&["canary_db", "orders", "k"])
                };
                let over_col = if keep >= 2 {
                    join(&["srv_a", "cat_b", "canary_db", "public", "orders", "k"])
                } else {
                    join(&["srv_a", "cat_b", "canary_db", "orders", "k"])
                };
                let q_canary = q("canary_db");
                let q_orders = q("orders");
                let q_k = q("k");

                let cases: Vec<(&str, String, Option<&str>)> = vec![
                    ("from", format!("(EXISTS (SELECT 1 FROM {cm} {rel}))"), Some("orders")),
                    ("join", format!("(EXISTS (SELECT 1 FROM a JOIN {cm} {rel} ON a.id = orders.id))"), Some("orders")),
                    ("into", format!("(INSERT INTO {cm} {rel} VALUES (1))"), Some("orders")),
                    ("update", format!("(UPDATE {cm} {rel} SET k = 1)"), Some("orders")),
                    ("table", format!("(TABLE {cm} {rel})"), Some("orders")),
                    ("using_delete", format!("(DELETE FROM a USING {cm} {rel} WHERE a.id = 1)"), Some("orders")),
                    ("using_merge", format!("(MERGE INTO a USING {cm} {rel} ON a.id = 1)"), Some("orders")),
                    ("using_comma", format!("(DELETE FROM a USING b, {cm} {rel} WHERE a.id = 1)"), Some("orders")),
                    ("from_comma", format!("(EXISTS (SELECT 1 FROM a, {cm} {rel}))"), Some("orders")),
                    ("from_only", format!("(EXISTS (SELECT 1 FROM ONLY {cm} {rel}))"), Some("orders")),
                    ("from_lateral", format!("(EXISTS (SELECT 1 FROM LATERAL {cm} {rel}))"), Some("orders")),
                    ("from_paren", format!("(EXISTS (SELECT 1 FROM ({cm} {rel})))"), Some("orders")),
                    ("from_paren_comma", format!("(EXISTS (SELECT 1 FROM (a, {cm} {rel})))"), Some("orders")),
                    ("over_cap_rel", format!("(EXISTS (SELECT 1 FROM {cm} {over_rel}))"), Some("orders")),
                    ("cast_double_colon", format!("(x::{cm}{ty} = 1)"), Some("my_type")),
                    ("cast_as", format!("(CAST(x AS {cm} {ty}) = 1)"), Some("my_type")),
                    ("function", format!("({fun}{cm}(1) = 1)"), Some("my_fn")),
                    ("wildcard", format!("(SELECT {rel}{cm}.{cm}* FROM a)"), Some("orders")),
                    ("double_paren_field", format!("((({rel})).{q_k} = 1)"), Some("orders")),
                    ("triple_paren_field", format!("(((({rel}))).{q_k} = 1)"), Some("orders")),
                    ("empty_star", format!("(SELECT {q_canary}{cm}..{cm}* FROM a)"), None),
                    ("empty_triple_star", format!("(SELECT {q_canary}{cm}...{cm}* FROM a)"), None),
                    ("empty_table", format!("(EXISTS (SELECT 1 FROM {q_canary}{cm}..{cm}{q_orders}))"), Some("orders")),
                    ("empty_col", format!("({q_canary}{cm}..{cm}{q_orders}{sep}{q_k} = 1)"), Some("orders")),
                    ("plain_col", format!("({col} = 1)"), Some("orders")),
                    ("over_cap_col", format!("({over_col} = 1)"), Some("orders")),
                ];

                for (pos, expr, expected_kept_leaf) in cases {
                    // 1. Portable plan expression redaction across ALL 6 engines.
                    let plan = PortablePlan {
                        engine: id.clone(),
                        kind: PlanKind::Estimated,
                        statement: None,
                        total_cost: 1.0,
                        root: PlanNode {
                            id: 0,
                            names: PlanNodeNames::default(),
                            op: op.to_owned(),
                            kind: NodeKind::Scan,
                            detail: None,
                            object: None,
                            index: None,
                            seek_predicate: None,
                            predicate: Some(expr.clone()),
                            est_rows: 1.0,
                            est_executions: 1.0,
                            act_rows: None,
                            act_executions: None,
                            rows_read: None,
                            table_rows: None,
                            subtree_cost: 1.0,
                            self_cost: 1.0,
                            act_time_ms: None,
                            runtime: None,
                            warnings: vec![],
                            props: Default::default(),
                            facts: PlanNodeFacts::default(),
                            children: vec![],
                        },
                        warnings: vec![],
                        index_hints: vec![],
                        props: Default::default(),
                        facts: PlanFacts::default(),
                        raw: None,
                        insights: None,
                        view: None,
                    };
                    let once = culprit_plans::redact::redact_portable_plan(&plan, policy, None);
                    let pred_once = once.root.predicate.as_deref().unwrap_or("");
                    assert!(
                        !pred_once.contains("canary_db")
                            && !pred_once.contains("srv_a")
                            && !pred_once.contains("cat_b"),
                        "{id:?} portable {pos} ({quote_mode}, comment={comment_mode}) leaked DB qualifier in {pred_once:?} (from {expr:?})"
                    );
                    // The qualifier pass runs before S9. Parenthesized non-query
                    // statements still exercise that pass, then lose the entire body.
                    let lead = expr.trim_start_matches('(').split_whitespace().next().unwrap();
                    let qualifier_output = if matches!(lead, "INSERT" | "UPDATE" | "DELETE" | "MERGE" | "TABLE")
                        && grammar.redact_template_leads.contains(&lead)
                    {
                        assert_eq!(pred_once, "(…", "{id:?} parenthesized {pos} must be withheld");
                        culprit_model::plan::strip_expression_db_qualifiers(&expr, grammar, keep).unwrap()
                    } else {
                        pred_once.to_owned()
                    };
                    assert!(
                        !qualifier_output.contains("canary_db")
                            && !qualifier_output.contains("srv_a")
                            && !qualifier_output.contains("cat_b")
                    );
                    assert!(
                        qualifier_output.contains("…."),
                        "{id:?} portable {pos} ({quote_mode}, comment={comment_mode}) must replace dropped prefix with ONE `….`: {qualifier_output:?}"
                    );
                    assert!(
                        !qualifier_output.contains("….…."),
                        "{id:?} portable {pos} ({quote_mode}, comment={comment_mode}) emitted multiple leading ellipses: {qualifier_output:?}"
                    );
                    if quote_mode == "bare"
                        && let Some(leaf) = expected_kept_leaf
                    {
                        assert!(
                            qualifier_output.contains(leaf),
                            "{id:?} portable {pos} ({quote_mode}, comment={comment_mode}) withheld instead of preserving {leaf:?}: {qualifier_output:?}"
                        );
                    }
                    let twice = culprit_plans::redact::redact_portable_plan(&once, policy, None);
                    assert_eq!(
                        twice.root.predicate, once.root.predicate,
                        "{id:?} portable {pos} ({quote_mode}, comment={comment_mode}) not idempotent: {pred_once:?}"
                    );

                    // 2. Native text / JSON plan redaction on every engine with text/JSON expression carriers.
                    //    Line-comment (`-- c\n`) cases contain newlines that intentionally split single-line
                    //    SQLite text lines, so keep those in JSON/PG/MySQL multiline carriers while running
                    //    single-line block/none modes across all native carriers.
                    let native_inputs: Vec<String> =
                        if id == crate::engine_ids::POSTGRES || id == crate::engine_ids::YUGABYTE {
                            vec![
                                format!("Filter: {expr}"),
                                format!(
                                    r#"{{"Plan":{{"Node Type":"Seq Scan","Filter":{}}}}}"#,
                                    serde_json::to_string(&expr).unwrap()
                                ),
                            ]
                        } else if id == crate::engine_ids::MYSQL {
                            vec![
                                format!("-> Filter: {expr}"),
                                format!(
                                    r#"{{"query_block":{{"table":{{"attached_condition":{}}}}}}}"#,
                                    serde_json::to_string(&expr).unwrap()
                                ),
                            ]
                        } else if id == crate::engine_ids::SQLITE && comment_mode != "line" {
                            vec![format!("|--SEARCH orders USING INDEX ix {expr}")]
                        } else if id == crate::engine_ids::CLICKHOUSE {
                            vec![format!(
                                r#"{{"Plan":{{"Node Type":"Filter","Description":{}}}}}"#,
                                serde_json::to_string(&expr).unwrap()
                            )]
                        } else {
                            vec![]
                        };

                    for native_in in native_inputs {
                        let out = crate::redact::redact_native_in(&native_in, policy);
                        assert!(
                            !out.contains("canary_db") && !out.contains("srv_a") && !out.contains("cat_b"),
                            "{id:?} native {pos} ({quote_mode}, comment={comment_mode}) leaked DB qualifier in {out:?} (from {native_in:?})"
                        );
                        assert_eq!(
                            crate::redact::redact_native_in(&out, policy),
                            out,
                            "{id:?} native {pos} ({quote_mode}, comment={comment_mode}) not idempotent: {out:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn text_plan_qualifiers_survive_mixed_multiline_boundaries_only_after_disclosure() {
    let roster = culprit_portable_roster::builtin_roster();
    let policy = roster.require(&crate::engine_ids::POSTGRES).unwrap().plan_policy();
    for separator in [
        " -- PRIVATE_COMMENT\n /* across\n two lines */ ",
        " /* PRIVATE_COMMENT\n two lines */\n ",
        &" \n".repeat(16_384),
    ] {
        let input =
            format!("Filter: (PRIVATE_DB{separator}.public.orders.k = 'PRIVATE_LITERAL')\nIndex Cond: (id = 'a\nb')");
        let once = crate::redact::redact_native_in(&input, policy);
        assert!(!once.contains("PRIVATE_"));
        assert!(once.contains("public.orders.k"));
        assert!(once.ends_with("\nIndex Cond: (id = '?')"));
        assert_eq!(crate::redact::redact_native_in(&once, policy), once);
    }
}

#[test]
fn round44a_h3_h4_report_repros_object_labels_and_backstop() {
    let roster = culprit_portable_roster::builtin_roster();

    // 1. PostgreSQL & YugabyteDB exact repros + object-name labels + backstop.
    for id in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE] {
        let policy = roster.require(&id).unwrap().plan_policy();

        for (input, must_drop, must_keep) in [
            ("Filter: (prod_db/*c*/.public.orders.k = 1)", "prod_db", Some("public.orders.k")),
            ("Filter: (EXISTS (SELECT 1 FROM /*c*/ prod_db.public.orders))", "prod_db", Some("public.orders")),
            ("Filter: (prod_db.public.my_fn/*c*/(1))", "prod_db", Some("public.my_fn")),
            ("Filter: (EXISTS (SELECT 1 FROM a, prod_db.public.orders))", "prod_db", Some("public.orders")),
            ("Filter: (EXISTS (SELECT 1 FROM ONLY prod_db.public.orders))", "prod_db", Some("public.orders")),
            ("Filter: (EXISTS (SELECT 1 FROM (prod_db.public.orders)))", "prod_db", Some("public.orders")),
            ("Filter: (x::prod_db.public.my_enum = 'a')", "prod_db", Some("public.my_enum")),
            ("Filter: (CAST(x AS prod_db.public.my_enum) = 'a')", "prod_db", Some("public.my_enum")),
            ("Filter: (SELECT prod_db..* FROM t)", "prod_db", None),
            ("Filter: (SELECT prod_db...* FROM t)", "prod_db", None),
        ] {
            let out = crate::redact::redact_native_in(input, policy);
            assert!(!out.contains(must_drop), "{id:?} leaked {must_drop} in {out:?} (from {input:?})");
            if let Some(keep) = must_keep {
                assert!(out.contains(keep), "{id:?} lost {keep} in {out:?} (from {input:?})");
            }
            assert_eq!(crate::redact::redact_native_in(&out, policy), out, "{id:?} not idempotent: {out:?}");
        }

        // Object-name labels capped at keep_parts (= 2 on PG/YB).
        assert_eq!(
            crate::redact::redact_native_in("Relation: prod_db.public.orders", policy),
            "Relation: public.orders"
        );
        assert_eq!(
            crate::redact::redact_native_in("Trigger: prod_db.public.trg_audit", policy),
            "Trigger: public.trg_audit"
        );
        assert_eq!(
            crate::redact::redact_native_in("Conflict Arbiter Indexes: prod_db.public.idx_orders", policy),
            "Conflict Arbiter Indexes: public.idx_orders"
        );
        assert_eq!(
            crate::redact::redact_native_in(
                "Conflict Arbiter Indexes: prod_db.public.idx_a, prod_db.public.idx_b",
                policy
            ),
            "Conflict Arbiter Indexes: public.idx_a, public.idx_b"
        );
        // Hostile tails on object-name labels withhold.
        assert_eq!(crate::redact::redact_native_in("Relation: prod_db.public.orders WHERE x = 'CANARY'", policy), "…");
        assert_eq!(crate::redact::redact_native_in("Trigger: prod_db/*c*/.public.trg_audit", policy), "…");

        // Backstop: dangling dot and unclassifiable part adjacent to dot withhold.
        for bad in ["Filter: (prod_db. = 1)", "Filter: (prod_db.. = 1)", "Filter: ('x'.prod_db.public.orders = 1)"] {
            let out = crate::redact::redact_native_in(bad, policy);
            assert_eq!(out, "…", "{id:?} backstop must withhold {bad:?}, got {out:?}");
            assert!(!out.contains("prod_db"));
        }

        // Positive control: plain 3-part column and standalone decimal literals stay readable.
        assert_eq!(
            crate::redact::redact_native_in("Filter: (public.orders.k = 1.5 AND y = .5)", policy),
            "Filter: (public.orders.k = ? AND y = ?)"
        );
    }

    // 2. MySQL exact repros + backstop.
    let mysql = roster.require(&crate::engine_ids::MYSQL).unwrap().plan_policy();
    for input in [
        "-> Index lookup on orders using ix (prod_db/*c*/.orders.k = 1)  (cost=1.0 rows=1)",
        "-> Index lookup on orders using ix (prod_db.orders.\"k\" = 1)  (cost=1.0 rows=1)",
        "-> Index lookup on orders using ix (prod_db.2026orders.k = 1)  (cost=1.0 rows=1)",
        "-> Index lookup on orders using ix (prod_db.orders.true = 1)  (cost=1.0 rows=1)",
        "-> Filter: (EXISTS (SELECT 1 FROM a, prod_db.orders))",
        "-> Filter: (EXISTS (SELECT 1 FROM (prod_db.orders)))",
        "-> Filter: (CAST(x AS prod_db.my_type) = 1)",
    ] {
        let out = crate::redact::redact_native_in(input, mysql);
        assert!(!out.contains("prod_db"), "MySQL leaked prod_db in {out:?} (from {input:?})");
        assert_eq!(crate::redact::redact_native_in(&out, mysql), out, "MySQL not idempotent: {out:?}");
    }
    assert_eq!(crate::redact::redact_native_in("-> Filter: ('x'.prod_db.orders = 1)", mysql), "…");
    assert_eq!(crate::redact::redact_native_in("-> Filter: (prod_db. = 1)", mysql), "…");
    assert_eq!(
        crate::redact::redact_native_in("-> Filter: (orders.k = 1.5 AND y = .5)", mysql),
        "-> Filter: (orders.k = ? AND y = ?)"
    );

    // 3. SQLite exact repros + backstop.
    let sqlite = roster.require(&crate::engine_ids::SQLITE).unwrap().plan_policy();
    for input in [
        "|--SEARCH orders USING INDEX ix (attached_vault/*c*/.orders.k = 1)",
        "|--SEARCH orders USING INDEX ix (attached_vault.orders.\"k\" = 1)",
        "|--SEARCH orders USING INDEX ix (attached_vault.\"orders\".k = 1)",
        "|--SEARCH orders USING INDEX ix (EXISTS (SELECT 1 FROM a, attached_vault.orders))",
        "|--SEARCH orders USING INDEX ix (EXISTS (SELECT 1 FROM (attached_vault.orders)))",
    ] {
        let out = crate::redact::redact_native_in(input, sqlite);
        assert!(!out.contains("attached_vault"), "SQLite leaked attached_vault in {out:?} (from {input:?})");
        assert_eq!(crate::redact::redact_native_in(&out, sqlite), out, "SQLite not idempotent: {out:?}");
    }
    assert_eq!(
        crate::redact::redact_native_in("|--SEARCH orders USING INDEX ix ('x'.attached_vault.orders = 1)", sqlite),
        "…"
    );
    assert_eq!(crate::redact::redact_native_in("|--SEARCH orders USING INDEX ix (attached_vault. = 1)", sqlite), "…");
}

#[test]
fn round44b_h1_class1_and_class2_reject_cc_and_cf_format_chars() {
    use culprit_model::plan::{
        NodeKind, PlanChangedColumn, PlanFacts, PlanIndexHint, PlanKind, PlanNode, PlanNodeFacts, PlanNodeNames,
        PlanRelationName, PortablePlan, SqlIdent,
    };

    let roster = culprit_portable_roster::builtin_roster();

    // Control (`Cc`) and Unicode format/BiDi/zero-width (`Cf`) characters must be refused in
    // BOTH Class-1 delimited names (`SqlIdent`, `JSON_IDENT`, Showplan bracketed attributes)
    // and Class-2 text-plan name slots, alongside over-bound (>128 byte) names.
    let forbidden_chars: &[char] = &[
        '\x00', '\x07', '\n', '\r', '\t', '\x1f', '\x7f', '\u{00AD}', '\u{061C}', '\u{200B}', '\u{200C}', '\u{200D}',
        '\u{200E}', '\u{200F}', '\u{202A}', '\u{202D}', '\u{202E}', '\u{2060}', '\u{2066}', '\u{FEFF}',
    ];
    let overbound = "a".repeat(129);

    for owner in roster.engines() {
        let id = owner.id();
        let policy = owner.plan_policy();
        let op = policy.plan.plan_operators[0];

        let mut bad_names: Vec<String> = forbidden_chars.iter().map(|c| format!("orders{c}CANARY")).collect();
        bad_names.push(overbound.clone());

        for bad in &bad_names {
            let Ok(ident) = SqlIdent::new(bad.clone()) else { continue };
            let plan = PortablePlan {
                engine: id.clone(),
                kind: PlanKind::Estimated,
                statement: None,
                total_cost: 1.0,
                root: PlanNode {
                    id: 1,
                    names: PlanNodeNames {
                        relation: Some(PlanRelationName {
                            catalog: Some(SqlIdent::new("CANARY_CATALOG").unwrap()),
                            schema: Some(ident.clone()),
                            relation: ident.clone(),
                        }),
                        index: Some(ident.clone()),
                        alias: Some(ident.clone()),
                        partition_parent: Some(PlanRelationName {
                            catalog: Some(SqlIdent::new("CANARY_PARENT_CAT").unwrap()),
                            schema: None,
                            relation: ident.clone(),
                        }),
                    },
                    op: op.into(),
                    kind: NodeKind::Scan,
                    detail: None,
                    object: Some(bad.clone()),
                    index: Some(bad.clone()),
                    seek_predicate: None,
                    predicate: None,
                    est_rows: 1.0,
                    est_executions: 1.0,
                    act_rows: None,
                    act_executions: None,
                    rows_read: None,
                    table_rows: None,
                    subtree_cost: 1.0,
                    self_cost: 1.0,
                    act_time_ms: None,
                    runtime: None,
                    warnings: vec![],
                    props: Default::default(),
                    facts: PlanNodeFacts::default(),
                    children: vec![],
                },
                warnings: vec![],
                index_hints: vec![PlanIndexHint {
                    target: Some(PlanRelationName { catalog: None, schema: None, relation: ident.clone() }),
                    equality: vec![SqlIdent::new("good_eq").unwrap(), ident.clone()],
                    inequality: vec![ident.clone()],
                    include: vec![ident.clone()],
                    impact_pct: 10.0,
                }],
                props: Default::default(),
                facts: PlanFacts {
                    changed_columns: vec![PlanChangedColumn {
                        schema: Some(ident.clone()),
                        table: ident.clone(),
                        column: ident.clone(),
                        data_type: "int".into(),
                    }],
                    ..Default::default()
                },
                raw: None,
                insights: None,
                view: None,
            };

            let redacted = culprit_plans::redact::redact_portable_plan(&plan, policy, None);
            assert!(redacted.root.names.relation.is_none(), "{id:?} must withhold bad relation {bad:?}");
            assert!(redacted.root.names.index.is_none(), "{id:?} must withhold bad index {bad:?}");
            assert!(redacted.root.names.alias.is_none(), "{id:?} must withhold bad alias {bad:?}");
            assert!(redacted.root.names.partition_parent.is_none(), "{id:?} must withhold bad parent {bad:?}");
            assert!(redacted.root.object.is_none(), "{id:?} must withhold bad Class-2 object {bad:?}");
            assert!(redacted.root.index.is_none(), "{id:?} must withhold bad Class-2 index {bad:?}");
            assert!(redacted.index_hints[0].target.is_none(), "{id:?} must withhold bad hint target {bad:?}");
            assert_eq!(redacted.index_hints[0].equality, vec![SqlIdent::new("good_eq").unwrap()]);
            assert!(redacted.index_hints[0].inequality.is_empty());
            assert!(redacted.index_hints[0].include.is_empty());
            assert!(redacted.facts.changed_columns.is_empty());
            let wire = serde_json::to_string(&redacted).unwrap();
            assert!(!wire.contains("CANARY"), "{id:?} leaked canary for {bad:?}: {wire}");
        }
    }

    // Class-1 JSON_IDENT rejects Cc/Cf format characters and over-bound names.
    let pg = roster.require(&crate::engine_ids::POSTGRES).unwrap().plan_policy();
    let pg_bidi_json = crate::redact::redact_native_in(
        r#"{"Plan":{"Node Type":"Index Scan","Index Name":"ix\u202ECANARY","Relation Name":"tbl\u200BCANARY"}}"#,
        pg,
    );
    assert!(!pg_bidi_json.contains("CANARY"), "PG JSON_IDENT leaked Cf char: {pg_bidi_json}");

    // MySQL `schema_name` is a database qualifier (ident_keep_parts == 1) and must be masked in JSON too.
    let mysql = roster.require(&crate::engine_ids::MYSQL).unwrap().plan_policy();
    let mysql_v2 = crate::redact::redact_native_in(
        r#"{"operation":"Table scan on orders","table_name":"orders","schema_name":"CANARY_MYSQL_DB","index_name":"ix\u202ECANARY"}"#,
        mysql,
    );
    assert!(!mysql_v2.contains("CANARY_MYSQL_DB"), "MySQL JSON schema_name leaked DB: {mysql_v2}");
    assert!(!mysql_v2.contains("CANARY"), "MySQL JSON_IDENT leaked Cf char: {mysql_v2}");
    assert!(mysql_v2.contains(r#""table_name": "orders""#), "MySQL valid table_name lost: {mysql_v2}");

    // Showplan XML Class-1 bracketed attributes reject Cf/BiDi chars while keeping valid bracketed names.
    let mssql = roster.require(&crate::engine_ids::MSSQL).unwrap().plan_policy();
    let xml = r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple><QueryPlan><RelOp NodeId="0" PhysicalOp="Index Scan" LogicalOp="Index Scan"><IndexScan><Object Database="[CANARY_DB]" Schema="[s.on]" Table="[bad&#x202E;CANARY]" Index="[PK]]_Orders]" Alias="[a&#x200B;CANARY]" /></IndexScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
    let redacted_xml = crate::redact::redact_native_in(xml, mssql);
    assert!(!redacted_xml.contains("CANARY"), "Showplan XML leaked DB or Cf attr: {redacted_xml}");
    assert!(redacted_xml.contains("[s.on]"), "Showplan XML lost valid bracketed schema: {redacted_xml}");
    assert!(redacted_xml.contains("[PK]]_Orders]"), "Showplan XML lost valid bracketed index: {redacted_xml}");

    // Class-2 text-plan name slots reject Cf/BiDi and pure-digit tokens across text-plan engines.
    for text_bad in [
        "Index Scan using ix\u{202E}CANARY on orders  (cost=0.00..1.00 rows=1 width=4)",
        "Index Scan using \"ix\u{202E}CANARY\" on orders  (cost=0.00..1.00 rows=1 width=4)",
        "Index Scan using 12345 on orders  (cost=0.00..1.00 rows=1 width=4)",
    ] {
        let out = crate::redact::redact_native_in(text_bad, pg);
        assert!(!out.contains("CANARY") && !out.contains("12345"), "PG text leaked {text_bad:?} -> {out:?}");
    }
}

#[derive(Clone, Copy, Debug)]
enum PlanRenderFormat {
    Plain,
    Markdown,
    Html,
}

/// One helper for every text rendering of a plan across every roster engine:
/// 1. Positively assert every name in `required_present` appears in its strictly quoted and
///    format-escaped form (never passing vacuously when a renderer drops a name).
/// 2. Strip every quoted (and format-escaped) form of `hostile_names`, then assert no raw
///    (or unquoted format-escaped) hostile name remains.
fn assert_plan_never_unquoted(
    rendered: &str,
    grammar: &culprit_model::GrammarProfile,
    hostile_names: &[&str],
    required_present: &[&str],
    format: PlanRenderFormat,
    context: &str,
) {
    for &req in required_present {
        let q = grammar.quote_strict(req).unwrap();
        let present = match format {
            PlanRenderFormat::Plain => rendered.contains(&q),
            PlanRenderFormat::Markdown => {
                rendered.contains(&culprit_plans::export::markdown::text(&q))
                    || rendered.contains(&culprit_plans::export::markdown::code(&q))
                    || hostile_names.iter().any(|&other| {
                        let qo = grammar.quote_strict(other).unwrap();
                        rendered.contains(&culprit_plans::export::markdown::code(&format!("{q}.{qo}")))
                            || rendered.contains(&culprit_plans::export::markdown::code(&format!("{qo}.{q}")))
                    })
            }
            PlanRenderFormat::Html => rendered.contains(&culprit_plans::export::svg::escape(&q)),
        };
        assert!(
            present,
            "{context}: required hostile name {req:?} missing in quoted+escaped form ({q:?}):\n{rendered}"
        );
    }

    let mut quoted_forms: Vec<String> = Vec::new();
    for &name in hostile_names {
        let q = grammar.quote_strict(name).unwrap();
        match format {
            PlanRenderFormat::Plain => quoted_forms.push(q),
            PlanRenderFormat::Markdown => {
                quoted_forms.push(culprit_plans::export::markdown::text(&q));
                quoted_forms.push(culprit_plans::export::markdown::code(&q));
            }
            PlanRenderFormat::Html => quoted_forms.push(culprit_plans::export::svg::escape(&q)),
        }
    }
    if matches!(format, PlanRenderFormat::Markdown) {
        for &a in hostile_names {
            let qa = grammar.quote_strict(a).unwrap();
            for &b in hostile_names {
                let qb = grammar.quote_strict(b).unwrap();
                quoted_forms.push(culprit_plans::export::markdown::code(&format!("{qa}.{qb}")));
            }
        }
    }
    quoted_forms.sort_by_key(|s| std::cmp::Reverse(s.len()));
    quoted_forms.dedup();

    let mut stripped = rendered.to_owned();
    for form in &quoted_forms {
        stripped = stripped.replace(form, "");
    }
    for &name in hostile_names {
        assert!(
            !stripped.contains(name),
            "{context}: raw hostile name {name:?} appeared unquoted or unescaped in:\n{rendered}"
        );
        match format {
            PlanRenderFormat::Markdown => {
                let esc = culprit_plans::export::markdown::text(name);
                assert!(
                    !stripped.contains(&esc),
                    "{context}: Markdown-escaped hostile name {name:?} appeared unquoted in:\n{rendered}"
                );
            }
            PlanRenderFormat::Html => {
                let esc = culprit_plans::export::svg::escape(name);
                assert!(
                    !stripped.contains(&esc),
                    "{context}: HTML-escaped hostile name {name:?} appeared unquoted in:\n{rendered}"
                );
            }
            PlanRenderFormat::Plain => {}
        }
    }
}

fn strip_balanced_md_code_spans(md: &str) -> std::result::Result<String, String> {
    let bytes = md.as_bytes();
    let mut out = String::with_capacity(md.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'`') {
            out.push_str("\\`");
            i += 2;
            continue;
        }
        if bytes[i] == b'`' {
            let mut ticks = 0;
            while bytes.get(i + ticks) == Some(&b'`') {
                ticks += 1;
            }
            let mut j = i + ticks;
            let mut closed = None;
            while j < bytes.len() {
                if bytes[j] == b'\n' && bytes.get(j + 1) == Some(&b'\n') {
                    break;
                }
                if bytes[j] == b'`' {
                    let mut run = 0;
                    while bytes.get(j + run) == Some(&b'`') {
                        run += 1;
                    }
                    if run == ticks {
                        closed = Some(j + run);
                        break;
                    }
                    j += run;
                    continue;
                }
                j += 1;
            }
            let Some(end) = closed else {
                return Err(format!("unclosed {ticks}-backtick code span at byte {i} in:\n{md}"));
            };
            i = end;
            continue;
        }
        let ch = md[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

fn count_unescaped_md_pipes(line: &str) -> usize {
    let bytes = line.as_bytes();
    let mut count = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'|' {
            count += 1;
        }
        i += 1;
    }
    count
}

fn assert_md_escaping_intact(md: &str, context: &str) {
    let outside =
        strip_balanced_md_code_spans(md).unwrap_or_else(|err| panic!("{context}: broken Markdown code span: {err}"));
    assert!(!outside.contains("<img"), "{context}: raw `<img` tag leaked in Markdown:\n{md}");
    assert!(
        !outside.replace("\\](", "").contains("]("),
        "{context}: unescaped Markdown link syntax `](` leaked:\n{md}"
    );
    assert!(!outside.replace("\\`", "").contains('`'), "{context}: unescaped backtick leaked outside code span:\n{md}");
    for (idx, _) in outside.match_indices('&') {
        let tail = &outside[idx..];
        assert!(
            tail.starts_with("&lt;")
                || tail.starts_with("&gt;")
                || tail.starts_with("&amp;")
                || tail.starts_with("&quot;")
                || tail.starts_with("&#"),
            "{context}: unescaped `&` leaked in Markdown at {tail:?}:\n{md}"
        );
    }
    let mut expected_pipes: Option<usize> = None;
    for line in md.lines() {
        if line.starts_with('|') && line.ends_with('|') {
            let pipes = count_unescaped_md_pipes(line);
            match expected_pipes {
                None => expected_pipes = Some(pipes),
                Some(exp) => assert_eq!(
                    pipes, exp,
                    "{context}: unescaped pipe broke Markdown table row ({pipes} vs {exp}): {line}\n{md}"
                ),
            }
        } else {
            expected_pipes = None;
        }
    }
}

fn assert_html_svg_escaping_intact(html: &str, context: &str) {
    assert!(!html.contains("<img"), "{context}: raw `<img` tag leaked in HTML/SVG:\n{html}");
    assert!(!html.contains("&`"), "{context}: raw unescaped `&` leaked in HTML/SVG:\n{html}");
    let mut cursor = html;
    while let Some(at) = cursor.find(r#"<text class="obj""#) {
        let rest = &cursor[at..];
        let Some(gt) = rest.find('>') else { break };
        let after_gt = &rest[gt + 1..];
        let Some(end) = after_gt.find("</text>") else { break };
        let content = &after_gt[..end];
        if content.starts_with("&quot;") || content.starts_with('`') || content.starts_with('[') {
            assert!(
                !content.ends_with('…'),
                "{context}: SVG truncated a quoted Class-1 label inside its quotes: {content:?}"
            );
        }
        cursor = &after_gt[end + "</text>".len()..];
    }
}

#[test]
fn round44b_h1_class1_hostile_names_survive_single_component_and_render_strictly_quoted() {
    use culprit_model::plan::{
        ExportFormat, ExportNote, ExportOptions, NodeKind, PlanChangedColumn, PlanFacts, PlanIndexHint, PlanKind,
        PlanNode, PlanNodeFacts, PlanNodeNames, PlanRelationName, PlanViewContext, PlanWarning, PortablePlan, SqlIdent,
    };

    let roster = culprit_portable_roster::builtin_roster();
    let scope = crate::analysis::plan_presentation::scope(&roster);

    // Exact hostile Class-1 strings from `culprit-plans/src/redact.rs` + `review-round44b.md` + format-breaking
    // characters (`|`, `<`, `&`, backtick, and newline-free `](`).
    let fmt_hostile = r#"bad|<img&`x](y"#;
    let hostile_cases: &[(&str, &str, &str)] = &[
        ("CANARY_SCHEMA'", "orders WHERE x = 'CANARY_REL'", "ix; CANARY_NAMES_IDX"),
        ("s.on", "a.b", "x\"y"),
        ("bad; CANARY_CHG_SCH", "parent WHERE s = 'CANARY_PARENT'", "PK]_Orders"),
        ("-987654321", "alice@prod.internal", "my`idx"),
        ("123", "123 orders", "public.123"),
        (fmt_hostile, fmt_hostile, fmt_hostile),
    ];

    for owner in roster.engines() {
        let id = owner.id();
        let policy = owner.plan_policy();
        let grammar = policy.grammar();
        let keep_schema = policy.plan.plan_ident_keep_parts >= 2;
        let op = policy.plan.plan_operators[0];
        let parent_kind = policy.plan.parent_advice_kinds.first().map(|&k| k.to_owned());

        for &(schema_raw, rel_raw, idx_raw) in hostile_cases {
            let alias_raw = "a; CANARY_NAMES_ALIAS";
            let parent_raw = "parent WHERE s = 'CANARY_PARENT'";
            let hint_rel_raw = if rel_raw == fmt_hostile { r#"hrel|<img&`x](y"# } else { "bad; CANARY_HINT_REL" };
            let hint_eq_raw = if rel_raw == fmt_hostile { fmt_hostile } else { "bad; CANARY_HINT_EQ" };
            let hint_ineq_raw = if rel_raw == fmt_hostile { fmt_hostile } else { "bad; CANARY_HINT_INEQ" };
            let hint_inc_raw = if rel_raw == fmt_hostile { fmt_hostile } else { "bad; CANARY_HINT_INC" };
            let chg_sch_raw = if rel_raw == fmt_hostile { fmt_hostile } else { "bad; CANARY_CHG_SCH" };
            let all_ten: &[&str] = &[
                schema_raw,
                rel_raw,
                idx_raw,
                alias_raw,
                parent_raw,
                hint_rel_raw,
                hint_eq_raw,
                hint_ineq_raw,
                hint_inc_raw,
                chg_sch_raw,
            ];

            let make_node = |node_id: u32,
                             kind: NodeKind,
                             predicate: Option<&str>,
                             use_parent_kind: bool,
                             heap_fetches: Option<f64>| PlanNode {
                id: node_id,
                names: PlanNodeNames {
                    relation: Some(PlanRelationName {
                        catalog: Some(SqlIdent::new("CANARY_CATALOG").unwrap()),
                        schema: Some(SqlIdent::new(schema_raw).unwrap()),
                        relation: SqlIdent::new(rel_raw).unwrap(),
                    }),
                    index: Some(SqlIdent::new(idx_raw).unwrap()),
                    alias: Some(SqlIdent::new(alias_raw).unwrap()),
                    partition_parent: Some(PlanRelationName {
                        catalog: Some(SqlIdent::new("CANARY_PARENT_CAT").unwrap()),
                        schema: Some(SqlIdent::new(schema_raw).unwrap()),
                        relation: SqlIdent::new(parent_raw).unwrap(),
                    }),
                },
                op: op.into(),
                kind,
                detail: None,
                object: Some(rel_raw.into()),
                index: Some(idx_raw.into()),
                seek_predicate: (kind == NodeKind::Seek).then(|| "status = '?'".into()),
                predicate: predicate.map(str::to_owned),
                est_rows: 10.0,
                est_executions: 1.0,
                act_rows: Some(500.0),
                act_executions: Some(1.0),
                rows_read: Some(50_000.0),
                table_rows: Some(50_000.0),
                subtree_cost: 50.0,
                self_cost: 50.0,
                act_time_ms: Some(200.0),
                runtime: None,
                warnings: vec![PlanWarning::MissingStatistics],
                props: Default::default(),
                facts: PlanNodeFacts {
                    columns_without_statistics: vec!["status".into()],
                    table_kind: if use_parent_kind { parent_kind.clone() } else { None },
                    heap_fetches,
                    ..Default::default()
                },
                children: vec![],
            };

            let child_scan = make_node(2, NodeKind::Scan, Some("status = '?'"), false, None);
            let child_func = make_node(3, NodeKind::Scan, Some("lower(status) = '?'"), true, None);
            let mut root = make_node(1, NodeKind::Seek, None, false, Some(5_000.0));
            root.children = vec![child_scan, child_func];

            let plan = PortablePlan {
                engine: id.clone(),
                kind: PlanKind::Actual,
                statement: None,
                total_cost: 200.0,
                root,
                warnings: vec![],
                index_hints: vec![PlanIndexHint {
                    target: Some(PlanRelationName {
                        catalog: Some(SqlIdent::new("CANARY_HINT_CAT").unwrap()),
                        schema: Some(SqlIdent::new(schema_raw).unwrap()),
                        relation: SqlIdent::new(hint_rel_raw).unwrap(),
                    }),
                    equality: vec![SqlIdent::new("good_eq").unwrap(), SqlIdent::new(hint_eq_raw).unwrap()],
                    inequality: vec![SqlIdent::new(hint_ineq_raw).unwrap()],
                    include: vec![SqlIdent::new(hint_inc_raw).unwrap()],
                    impact_pct: 50.0,
                }],
                props: Default::default(),
                facts: PlanFacts {
                    changed_columns: vec![PlanChangedColumn {
                        schema: Some(SqlIdent::new(chg_sch_raw).unwrap()),
                        table: SqlIdent::new(rel_raw).unwrap(),
                        column: SqlIdent::new(idx_raw).unwrap(),
                        data_type: "varchar(200)".into(),
                    }],
                    ..Default::default()
                },
                raw: None,
                insights: None,
                view: None,
            };

            let redacted = culprit_plans::redact::redact_portable_plan(&plan, policy, None);
            let again = culprit_plans::redact::redact_portable_plan(&redacted, policy, None);
            assert_eq!(
                serde_json::to_string(&again).unwrap(),
                serde_json::to_string(&redacted).unwrap(),
                "{id:?} Class-1 redaction not idempotent"
            );

            // Structural DB cutting & single-component survival.
            let rel = redacted.root.names.relation.as_ref().expect("Class-1 relation must survive");
            assert!(rel.catalog.is_none(), "{id:?} must drop catalog");
            if keep_schema {
                assert_eq!(rel.schema.as_ref().map(SqlIdent::as_str), Some(schema_raw));
            } else {
                assert!(rel.schema.is_none(), "{id:?} must drop schema when ident_keep_parts == 1");
            }
            assert_eq!(rel.relation.as_str(), rel_raw);
            assert_eq!(redacted.root.names.index.as_ref().map(SqlIdent::as_str), Some(idx_raw));
            assert_eq!(redacted.root.names.alias.as_ref().map(SqlIdent::as_str), Some(alias_raw));
            let wire = serde_json::to_string(&redacted).unwrap();
            assert!(
                !wire.contains("CANARY_CATALOG")
                    && !wire.contains("CANARY_PARENT_CAT")
                    && !wire.contains("CANARY_HINT_CAT")
            );

            let q_rel = grammar.quote_strict(rel_raw).unwrap();
            let q_idx = grammar.quote_strict(idx_raw).unwrap();
            let q_rel_full = if keep_schema {
                format!("{}.{q_rel}", grammar.quote_strict(schema_raw).unwrap())
            } else {
                q_rel.clone()
            };
            let q_hint_rel = grammar.quote_strict(hint_rel_raw).unwrap();
            let q_hint_eq = grammar.quote_strict(hint_eq_raw).unwrap();
            let q_hint_ineq = grammar.quote_strict(hint_ineq_raw).unwrap();
            let q_hint_inc = grammar.quote_strict(hint_inc_raw).unwrap();
            let q_parent = grammar.quote_strict(parent_raw).unwrap();
            // Lookup-only Class-1 fields (`names.alias` and `facts.changed_columns`) are not interpolated into
            // plan text renderings; verify their structural survival directly on the redacted portable plan.
            if keep_schema {
                assert_eq!(
                    redacted.facts.changed_columns[0].schema.as_ref().map(SqlIdent::as_str),
                    Some(chg_sch_raw),
                    "{id:?} must keep Class-1 changed_columns schema"
                );
            } else {
                assert!(
                    redacted.facts.changed_columns[0].schema.is_none(),
                    "{id:?} must drop changed_columns schema when ident_keep_parts == 1"
                );
            }
            let notes = vec![ExportNote {
                title: "Step note".into(),
                detail: Some("Step detail".into()),
                fix: Some("Step fix".into()),
                node: Some(1),
            }];
            let opts = ExportOptions { redact: true, notes };

            // 1. Plan tree text rendering (`format_plan_tree_in`): surfaces relation (+ schema when
            //    `ident_keep_parts >= 2`) and index; does not render alias, partition_parent, hints, or changed_columns.
            let input = culprit_plans::insights::PlanInput::for_policy(&redacted, policy);
            let tree = culprit_plans::export::format_plan_tree_in(input);
            let tree_req: Vec<&str> =
                if keep_schema { vec![schema_raw, rel_raw, idx_raw] } else { vec![rel_raw, idx_raw] };
            assert!(tree.contains(&q_rel_full), "{id:?} tree must quote relation {q_rel_full:?}: {tree}");
            assert!(tree.contains(&q_idx), "{id:?} tree must quote index {q_idx:?}: {tree}");
            assert_plan_never_unquoted(
                &tree,
                grammar,
                all_ten,
                &tree_req,
                PlanRenderFormat::Plain,
                &format!("{id:?} tree"),
            );

            // 2. `where_for_grammar` (leaf relation + index) and `node_label_for_grammar` (leaf relation only).
            let where_text = culprit_plans::export::where_for_grammar(&redacted.root, grammar);
            assert_plan_never_unquoted(
                &where_text,
                grammar,
                all_ten,
                &[rel_raw, idx_raw],
                PlanRenderFormat::Plain,
                &format!("{id:?} where"),
            );
            let node_lbl = culprit_plans::export::node_label_for_grammar(&redacted.root, grammar);
            assert_plan_never_unquoted(
                &node_lbl,
                grammar,
                all_ten,
                &[rel_raw],
                PlanRenderFormat::Plain,
                &format!("{id:?} node_label"),
            );

            // 3. Markdown rendering (`plan_markdown_in` with redact: true + notes) + explicit 8-check restoration
            //    + escaping check. Surfaces schema (when kept), relation, index, and all 4 index_hint names;
            //    lookup-only fields (`alias`, `changed_columns`) and `partition_parent` (insights-only) do not render here.
            let q_hint_rel_full = if keep_schema {
                format!("{}.{q_hint_rel}", grammar.quote_strict(schema_raw).unwrap())
            } else {
                q_hint_rel.clone()
            };
            let md = culprit_plans::export::plan_markdown_in(
                culprit_plans::insights::PlanInput::for_policy(&plan, policy),
                "Plan",
                &opts,
                "2026-12-07T00:00:00Z",
            );
            let md_cell_rel = culprit_plans::export::markdown::text(&q_rel);
            let md_cell_idx = culprit_plans::export::markdown::text(&q_idx);
            let md_q_eq = culprit_plans::export::markdown::text(&q_hint_eq);
            let md_q_ineq = culprit_plans::export::markdown::text(&q_hint_ineq);
            let md_q_inc = culprit_plans::export::markdown::text(&q_hint_inc);
            assert!(md.contains(&md_cell_rel), "{id:?} md must contain quoted+escaped cell rel {md_cell_rel:?}: {md}");
            assert!(md.contains(&md_cell_idx), "{id:?} md must contain quoted+escaped cell idx {md_cell_idx:?}: {md}");
            assert!(
                md.contains(&culprit_plans::export::markdown::code(&q_hint_rel_full)),
                "{id:?} md must contain quoted+escaped hint target {q_hint_rel_full:?}: {md}"
            );
            assert!(md.contains(&md_q_eq), "{id:?} md must contain quoted+escaped hint equality {md_q_eq:?}: {md}");
            assert!(
                md.contains(&md_q_ineq),
                "{id:?} md must contain quoted+escaped hint inequality {md_q_ineq:?}: {md}"
            );
            assert!(md.contains(&md_q_inc), "{id:?} md must contain quoted+escaped hint include {md_q_inc:?}: {md}");
            let mut md_req: Vec<&str> = vec![rel_raw, idx_raw, hint_rel_raw, hint_eq_raw, hint_ineq_raw, hint_inc_raw];
            if keep_schema {
                md_req.push(schema_raw);
            }
            assert_plan_never_unquoted(
                &md,
                grammar,
                all_ten,
                &md_req,
                PlanRenderFormat::Markdown,
                &format!("{id:?} markdown"),
            );
            assert_md_escaping_intact(&md, &format!("{id:?} markdown"));

            // 4. HTML + embedded SVG rendering (`plan_html_in` with redact: true + notes) + explicit presence + escaping.
            //    HTML plan exports render leaf relation and index (not schema, alias, partition_parent, index_hints,
            //    or changed_columns).
            let html = culprit_plans::export::plan_html_in(
                culprit_plans::insights::PlanInput::for_policy(&plan, policy),
                "Plan",
                &opts,
                "2026-12-07T00:00:00Z",
            );
            let html_rel = culprit_plans::export::svg::escape(&q_rel);
            let html_idx = culprit_plans::export::svg::escape(&q_idx);
            assert!(html.contains(&html_rel), "{id:?} html must contain quoted+escaped rel {html_rel:?}: {html}");
            assert!(html.contains(&html_idx), "{id:?} html must contain quoted+escaped idx {html_idx:?}: {html}");
            assert_plan_never_unquoted(
                &html,
                grammar,
                all_ten,
                &[rel_raw, idx_raw],
                PlanRenderFormat::Html,
                &format!("{id:?} html"),
            );
            assert_html_svg_escaping_intact(&html, &format!("{id:?} html"));

            // 5. Standalone SVG rendering (`svg::diagram_in`).
            //    SVG `fit_where_for_grammar` renders `rel · idx` if <= 27 chars, `rel` alone if <= 27 chars,
            //    or omits overflowing quoted labels cleanly (R47a-L1) so quotes are never cut mid-identifier.
            let svg =
                culprit_plans::export::svg::diagram_in(input, &std::collections::HashMap::new(), None, "Plan", "p");
            let full_where = format!("{q_rel} · {q_idx}");
            let svg_req: Vec<&str> = if full_where.chars().count() <= 27 {
                vec![rel_raw, idx_raw]
            } else if q_rel.chars().count() <= 27 {
                vec![rel_raw]
            } else {
                assert!(svg.contains("></text>"), "{id:?} overflowing quoted SVG label must omit, not cut: {svg}");
                vec![]
            };
            assert_plan_never_unquoted(
                &svg,
                grammar,
                all_ten,
                &svg_req,
                PlanRenderFormat::Html,
                &format!("{id:?} svg"),
            );
            assert_html_svg_escaping_intact(&svg, &format!("{id:?} svg"));

            // 6. Plan diff & plan compare text + diff markdown & diff HTML.
            //    `Plan::from_parts` enforces engine ownership (`validate_portable`): keep MSSQL-owned facts
            //    (`index_hints`, `changed_columns`, `MissingStatistics`, `columns_without_statistics`) only
            //    on MSSQL and Postgres-owned `heap_fetches` only on Postgres; portable fields run on all 6.
            let scope_to_owner = |src: &PortablePlan| -> PortablePlan {
                let mut owned = src.clone();
                let is_mssql = id == crate::engine_ids::MSSQL;
                let is_pg = id == crate::engine_ids::POSTGRES;
                if !is_mssql {
                    owned.index_hints.clear();
                    owned.facts.changed_columns.clear();
                }
                fn strip_node_facts(node: &mut PlanNode, is_mssql: bool, is_pg: bool) {
                    if !is_mssql {
                        node.warnings.retain(|w| *w != PlanWarning::MissingStatistics);
                        node.facts.columns_without_statistics.clear();
                    }
                    if !is_pg {
                        node.facts.heap_fetches = None;
                    }
                    for child in &mut node.children {
                        strip_node_facts(child, is_mssql, is_pg);
                    }
                }
                strip_node_facts(&mut owned.root, is_mssql, is_pg);
                owned
            };

            let wire_plan_a = scope_to_owner(&plan);
            let mut wire_plan_b = wire_plan_a.clone();
            wire_plan_b.root.kind = NodeKind::Scan;
            wire_plan_b.root.names.index = None;
            wire_plan_b.root.index = None;
            wire_plan_b.total_cost = 2_000.0;
            wire_plan_b.root.subtree_cost = 2_000.0;
            wire_plan_b.root.self_cost = 2_000.0;
            let wire_a = crate::Plan::from_parts(wire_plan_a.clone(), None).unwrap();
            let wire_b = crate::Plan::from_parts(wire_plan_b.clone(), None).unwrap();
            let wire_a_redacted =
                crate::Plan::from_parts(culprit_plans::redact::redact_portable_plan(&wire_plan_a, policy, None), None)
                    .unwrap();
            let wire_b_redacted =
                crate::Plan::from_parts(culprit_plans::redact::redact_portable_plan(&wire_plan_b, policy, None), None)
                    .unwrap();
            let diff = culprit_plans::compare_in(
                (&wire_a_redacted, "Before"),
                (&wire_b_redacted, "After"),
                culprit_plans::CompareCatalogs::default(),
                scope,
            )
            .unwrap();
            let mut diff_text = diff.headlines.join("\n");
            for c in &diff.changes {
                diff_text.push('\n');
                diff_text.push_str(&c.title);
                if let Some(d) = &c.detail {
                    diff_text.push('\n');
                    diff_text.push_str(d);
                }
            }
            for s in &diff.scenarios {
                diff_text.push('\n');
                diff_text.push_str(&s.title);
                if let Some(d) = &s.detail {
                    diff_text.push('\n');
                    diff_text.push_str(d);
                }
            }
            assert!(!diff.headlines.is_empty(), "{id:?} expected diff headlines");
            assert_plan_never_unquoted(
                &diff_text,
                grammar,
                all_ten,
                &[rel_raw, idx_raw],
                PlanRenderFormat::Plain,
                &format!("{id:?} diff"),
            );

            let diff_md = culprit_plans::export_diff_in(
                (&wire_a, "Before"),
                (&wire_b, "After"),
                culprit_plans::CompareCatalogs::default(),
                ExportFormat::Markdown,
                &opts,
                "2026-12-07T00:00:00Z",
                scope,
            )
            .unwrap()
            .contents;
            assert_plan_never_unquoted(
                &diff_md,
                grammar,
                all_ten,
                &[rel_raw, idx_raw],
                PlanRenderFormat::Markdown,
                &format!("{id:?} diff md"),
            );
            assert_md_escaping_intact(&diff_md, &format!("{id:?} diff md"));

            let diff_html = culprit_plans::export_diff_in(
                (&wire_a, "Before"),
                (&wire_b, "After"),
                culprit_plans::CompareCatalogs::default(),
                ExportFormat::Html,
                &opts,
                "2026-12-07T00:00:00Z",
                scope,
            )
            .unwrap()
            .contents;
            assert_plan_never_unquoted(
                &diff_html,
                grammar,
                all_ten,
                &[rel_raw, idx_raw],
                PlanRenderFormat::Html,
                &format!("{id:?} diff html"),
            );
            assert_html_svg_escaping_intact(&diff_html, &format!("{id:?} diff html"));

            // 7. Insights text (portable + engine-specific hooks + catalog-attached `scan_filter` `has_index`
            //    + MSSQL `stale_index_statistics_detail`).
            //    Surfaces relation on all 6 engines, index + hostile key column (`R49a-L1`) via `scan_filter`
            //    `has_index` on all 6, schema on `ident_keep_parts >= 2` engines, partition_parent on engines
            //    with `parent_advice_kinds`, and index_hint names + `stale_index_statistics_in` (including a
            //    hostile column name for `R49a-L1`) on MSSQL where those native facts are owned.
            //    `alias` and `changed_columns` are lookup-only and never interpolated into insight prose.
            let context = PlanViewContext { measurement: None, runs: None, insights: None };
            let insights = culprit_plans::insights_in(&wire_a_redacted, &context, scope).unwrap();
            assert!(!insights.items.is_empty(), "{id:?} expected insights to fire on hostile plan");
            let mut insights_text = String::new();
            for item in &insights.items {
                insights_text.push_str(&item.title);
                insights_text.push('\n');
                insights_text.push_str(&item.detail);
                insights_text.push('\n');
                insights_text.push_str(&item.fix);
                insights_text.push('\n');
                insights_text.push_str(&item.verify);
                insights_text.push('\n');
            }
            if parent_kind.is_some() {
                assert!(
                    insights_text.contains(&q_parent),
                    "{id:?} insights must quote partition_parent {q_parent:?}: {insights_text}"
                );
            }
            let hostile_col = "bad col";
            let mut cat_plan = wire_a_redacted.portable().clone();
            cat_plan.root.children[0].predicate = Some(format!("{} = '?'", grammar.quote_strict(hostile_col).unwrap()));
            cat_plan.root.children[0].facts.table_indexes = Some(vec![culprit_model::plan::PlanIndexColumns {
                name: idx_raw.into(),
                columns: vec![hostile_col.into()],
                hash_columns: Some(vec![hostile_col.into()]),
            }]);
            for item in
                culprit_plans::insights::insights_in(culprit_plans::insights::PlanInput::for_policy(&cat_plan, policy))
            {
                insights_text.push_str(&item.fix);
                insights_text.push('\n');
            }
            if id == crate::engine_ids::MSSQL {
                let mssql_input = culprit_plans::insights::PlanInput::for_policy(wire_a_redacted.portable(), policy);
                let stale = culprit_plans::insights::stale_index_statistics_in(mssql_input)
                    .expect("MSSQL plan missing statistics on seeked column must produce stale_index_statistics");
                insights_text.push_str(&stale.table);
                insights_text.push('\n');
                insights_text.push_str(&culprit_plans::insights::stale_index_statistics_detail(&stale, None));
                insights_text.push('\n');

                let mut col_plan = wire_a_redacted.portable().clone();
                col_plan.root.seek_predicate = Some(format!("{} = '?'", grammar.quote_strict(hostile_col).unwrap()));
                col_plan.root.facts.columns_without_statistics = vec![hostile_col.into()];
                let col_wire = crate::Plan::from_parts(col_plan.clone(), None).unwrap();
                let stale_col = culprit_plans::insights::stale_index_statistics_in(
                    culprit_plans::insights::PlanInput::for_policy(&col_plan, policy),
                )
                .expect("MSSQL hostile column missing statistics must produce stale context");
                let stale_col_detail = culprit_plans::insights::stale_index_statistics_detail(&stale_col, None);
                assert_plan_never_unquoted(
                    &stale_col_detail,
                    grammar,
                    &[hostile_col, idx_raw],
                    &[hostile_col, idx_raw],
                    PlanRenderFormat::Plain,
                    &format!("{id:?} R49a-L1 stale_index_statistics_detail"),
                );
                let col_insights = culprit_plans::insights_in(&col_wire, &context, scope).unwrap();
                let col_insights_text: String = col_insights
                    .items
                    .iter()
                    .map(|i| format!("{}\n{}\n{}\n{}", i.title, i.detail, i.fix, i.verify))
                    .collect::<Vec<_>>()
                    .join("\n");
                assert_plan_never_unquoted(
                    &col_insights_text,
                    grammar,
                    &[hostile_col, idx_raw],
                    &[hostile_col, idx_raw],
                    PlanRenderFormat::Plain,
                    &format!("{id:?} R49a-L1 mssql missing_statistics hook"),
                );
            }
            let mut insights_all: Vec<&str> = all_ten.to_vec();
            insights_all.push(hostile_col);
            let mut insights_req: Vec<&str> = vec![rel_raw, idx_raw, hostile_col];
            if keep_schema {
                insights_req.push(schema_raw);
            }
            if parent_kind.is_some() {
                insights_req.push(parent_raw);
            }
            if id == crate::engine_ids::MSSQL {
                insights_req.extend_from_slice(&[hint_rel_raw, hint_eq_raw, hint_ineq_raw, hint_inc_raw]);
            }
            assert_plan_never_unquoted(
                &insights_text,
                grammar,
                &insights_all,
                &insights_req,
                PlanRenderFormat::Plain,
                &format!("{id:?} insights"),
            );
        }
    }
}

#[test]
fn round44b_h1_text_plan_decoders_apply_class2_before_building_sql_ident() {
    let roster = culprit_portable_roster::builtin_roster();
    let scope = crate::analysis::plan_presentation::scope(&roster);

    let bad_index_tokens: &[&str] = &[
        "123",
        "987654321",
        "1_234",
        "14_000",
        "14_",
        "1.5",
        "1.5foo",
        "1e-3",
        "1e+3foo",
        "123 orders",
        "14 sensor_readings_pkey",
        "14_sensor orders",
        "public.123",
        "public.1_234",
        "ix; CANARY",
    ];

    let parse_with = |raw: &str, id: &crate::EngineId| {
        culprit_plans::read_plan_in(raw, culprit_plans::PlanSource::Hint(id), true, scope, |_, _| {}).unwrap()
    };

    // 1. PostgreSQL text decoder.
    for bad in bad_index_tokens {
        let raw = format!("Index Scan using {bad} on orders  (cost=0.00..1.00 rows=1 width=4)");
        let parsed = parse_with(&raw, &crate::engine_ids::POSTGRES);
        let root = &parsed.portable().root;
        assert!(root.index.is_none(), "PG text decoder must reject index {bad:?}, got {:?}", root.index);
        assert!(
            root.names.index.is_none(),
            "PG text decoder must reject names.index {bad:?}, got {:?}",
            root.names.index
        );

        let bmp = format!("Bitmap Index Scan on {bad}  (cost=0.00..1.00 rows=1 width=4)");
        let parsed_bmp = parse_with(&bmp, &crate::engine_ids::POSTGRES);
        let root_bmp = &parsed_bmp.portable().root;
        assert!(root_bmp.index.is_none(), "PG Bitmap Index Scan must reject {bad:?}");
        assert!(root_bmp.names.index.is_none(), "PG Bitmap Index Scan names.index must reject {bad:?}");
    }
    for pg_bad_rel in [
        "Seq Scan on orders WHERE x = 'CANARY'  (cost=0.00..1.00 rows=1 width=4)",
        "Seq Scan on orders;CANARY  (cost=0.00..1.00 rows=1 width=4)",
        "Seq Scan on \"orders\u{202E}CANARY\"  (cost=0.00..1.00 rows=1 width=4)",
    ] {
        let parsed = parse_with(pg_bad_rel, &crate::engine_ids::POSTGRES);
        let root = &parsed.portable().root;
        assert!(root.object.is_none(), "PG text decoder leaked object on {pg_bad_rel:?}: {:?}", root.object);
        assert!(
            root.names.relation.is_none(),
            "PG text decoder leaked relation on {pg_bad_rel:?}: {:?}",
            root.names.relation
        );
        assert!(root.names.alias.is_none(), "PG text decoder leaked alias on {pg_bad_rel:?}: {:?}", root.names.alias);
    }
    // Detail lines cannot smuggle header-only name keys (`Index Name`, `Relation Name`).
    let pg_detail_smuggle = "Seq Scan on orders  (cost=0.00..1.00 rows=1 width=4)\n  Index Name: 123 orders";
    let parsed_smuggle = parse_with(pg_detail_smuggle, &crate::engine_ids::POSTGRES);
    assert!(parsed_smuggle.portable().root.index.is_none());
    assert!(parsed_smuggle.portable().root.names.index.is_none());

    // Positive control: PG quoted Class-1 identifiers in text plans still decode intact.
    let pg_quoted = r#"Index Scan using "ix on ""ship""" on "sales.on hold"."orders.using part" "o on hold"  (cost=0.1..1 rows=1 width=4)"#;
    let parsed_pg_q = parse_with(pg_quoted, &crate::engine_ids::POSTGRES);
    assert_eq!(
        parsed_pg_q.portable().root.names.index.as_ref().map(culprit_model::plan::SqlIdent::as_str),
        Some(r#"ix on "ship""#)
    );

    // 2. MySQL TREE text decoder.
    for bad in bad_index_tokens {
        let raw = format!("-> Index lookup on orders using {bad} (k=1)  (cost=1.0 rows=1)");
        let parsed = parse_with(&raw, &crate::engine_ids::MYSQL);
        let root = &parsed.portable().root;
        assert!(root.index.is_none(), "MySQL TREE decoder must reject index {bad:?}, got {:?}", root.index);
        assert!(
            root.names.index.is_none(),
            "MySQL TREE decoder must reject names.index {bad:?}, got {:?}",
            root.names.index
        );
    }
    for mysql_bad_rel in [
        "-> Table scan on orders WHERE x = 'CANARY'  (cost=1.0 rows=1)",
        "-> Table scan on `orders\u{202E}CANARY`  (cost=1.0 rows=1)",
    ] {
        let parsed = parse_with(mysql_bad_rel, &crate::engine_ids::MYSQL);
        let root = &parsed.portable().root;
        assert!(root.object.is_none(), "MySQL TREE leaked object on {mysql_bad_rel:?}: {:?}", root.object);
        assert!(
            root.names.relation.is_none(),
            "MySQL TREE leaked relation on {mysql_bad_rel:?}: {:?}",
            root.names.relation
        );
    }

    // 3. SQLite text plan decoder.
    for bad in bad_index_tokens {
        let raw = format!("QUERY PLAN\n|--SEARCH orders USING INDEX {bad} (k=?)");
        let parsed = parse_with(&raw, &crate::engine_ids::SQLITE);
        let step = &parsed.portable().root.children[0];
        assert!(step.index.is_none(), "SQLite text decoder must reject index {bad:?}, got {:?}", step.index);
        assert!(
            step.names.index.is_none(),
            "SQLite text decoder must reject names.index {bad:?}, got {:?}",
            step.names.index
        );
    }
    for sqlite_bad_rel in [
        "QUERY PLAN\n|--SCAN orders WHERE x = 'CANARY'",
        "QUERY PLAN\n|--SCAN attached_vault.orders",
        "QUERY PLAN\n|--SCAN \"orders\u{202E}CANARY\"",
    ] {
        let parsed = parse_with(sqlite_bad_rel, &crate::engine_ids::SQLITE);
        let step = &parsed.portable().root.children[0];
        assert!(step.object.is_none(), "SQLite text decoder leaked object on {sqlite_bad_rel:?}: {:?}", step.object);
        assert!(
            step.names.relation.is_none(),
            "SQLite text decoder leaked relation on {sqlite_bad_rel:?}: {:?}",
            step.names.relation
        );
    }
}

#[test]
fn round44b_h2_subplan_sentinel_is_linear_on_adversarial_collision_chain() {
    let roster = culprit_portable_roster::builtin_roster();
    let pg = roster.require(&crate::engine_ids::POSTGRES).unwrap().plan_policy().grammar();

    // 1. Exact FNV-1a-32 preimage hashing to 0x0000_0000 with 4096 sequential sentinel collisions.
    //    The old retry loop performs 4097 full-text scans; a linear one-pass algorithm does 1.
    let mut crafted: String = (0..4096u32).map(|n| format!("__culprit_sp_{n:08x}_")).collect();
    crafted.push_str(" (SubPlan 1) AND x = 987654321 /*ax1qbd1*/");
    assert!(crafted.contains("987654321"), "canary must appear in crafted input before redaction");
    let (sentinel, scans) = culprit_model::plan::find_subplan_sentinel_with_stats(&crafted);
    assert_eq!(scans, 1, "sentinel selection must complete in 1 linear scan, got {scans}");
    assert!(!crafted.contains(&sentinel), "chosen sentinel {sentinel:?} appears in input");

    let redacted = culprit_model::plan::redact_plan_expression_for_grammar(&crafted, pg);
    assert!(
        redacted.contains("(SubPlan 1)"),
        "SubPlan 1 must survive: tail={:?}",
        &redacted[redacted.len().saturating_sub(80)..]
    );
    assert!(!redacted.contains("987654321") && !redacted.contains("ax1qbd1"), "expression values must mask");
    assert_eq!(culprit_model::plan::redact_plan_expression_for_grammar(&redacted, pg), redacted);

    // 2. 21-byte overlapped chain where trailing `_` of slot N is leading `_` of slot N+1.
    let mut overlapped = String::from("_");
    for n in 0..256u32 {
        overlapped.push_str(&format!("_culprit_sp_{n:08x}_"));
    }
    let (sentinel_ov, scans_ov) = culprit_model::plan::find_subplan_sentinel_with_stats(&overlapped);
    assert_eq!(scans_ov, 1, "overlapped chain must complete in 1 scan, got {scans_ov}");
    assert!(!overlapped.contains(&sentinel_ov), "chosen sentinel {sentinel_ov:?} appears in overlapped chain");

    // 3. Prefix self-overlap (`__culprit_sp___culprit_sp_00000000_`) must not skip slot 0.
    let prefix_overlap = "__culprit_sp___culprit_sp_00000000_ (SubPlan 1)";
    let (sentinel_po, scans_po) = culprit_model::plan::find_subplan_sentinel_with_stats(prefix_overlap);
    assert_eq!(scans_po, 1, "prefix-overlap input must complete in 1 scan, got {scans_po}");
    assert!(!prefix_overlap.contains(&sentinel_po), "chosen sentinel {sentinel_po:?} appears in prefix-overlap input");
}

#[test]
fn round47a_h2_m1_l1_and_round46b_m1_m2_r46a_m4_predicate_qualifiers_and_backslash_safety() {
    use culprit_model::plan::{
        NodeKind, PlanFacts, PlanKind, PlanNode, PlanNodeFacts, PlanNodeNames, PortablePlan,
        is_valid_decoded_plan_ident, redact_plan_expression_for_grammar, sanitize_sql_type_name,
        strip_expression_db_qualifiers,
    };

    let roster = culprit_portable_roster::builtin_roster();

    // 1. Shared Class-1 predicate bound (128 bytes) & forbidden chars (`Cc`, `Cf`, `U+2028`, `U+2029`).
    assert!(!is_valid_decoded_plan_ident(""));
    assert!(is_valid_decoded_plan_ident(&"a".repeat(128)));
    assert!(!is_valid_decoded_plan_ident(&"a".repeat(129)));
    for bad_ch in ['\x00', '\x07', '\n', '\r', '\u{202E}', '\u{200B}', '\u{2028}', '\u{2029}'] {
        assert!(!is_valid_decoded_plan_ident(&format!("orders{bad_ch}CANARY")));
    }

    // 2. R47a-H2: every closed quoted-identifier site in `plan/redact.rs` (`scan_sql_type_tokens`,
    //    `strip_expression_db_qualifiers`, `redact_plan_expression_for_grammar`) enforces the shared
    //    predicate and turns rejected quoted identifiers into `…` across all 6 roster engines.
    let overbound_ident = "a".repeat(129);
    let bad_bodies: Vec<String> = vec![
        "orders\u{202E}CANARY".into(),
        "orders\x07CANARY".into(),
        "orders\u{2028}CANARY".into(),
        "orders\u{2029}CANARY".into(),
        overbound_ident.clone(),
    ];
    for owner in roster.engines() {
        let id = owner.id();
        let policy = owner.plan_policy();
        let grammar = policy.grammar();
        let keep = policy.plan_ident_keep_parts();

        for body in &bad_bodies {
            let quoted = grammar.quote_strict(body).unwrap();
            // `scan_sql_type_tokens` (:488)
            assert!(
                sanitize_sql_type_name(&quoted, grammar, false).is_none(),
                "{id:?} sanitize_sql_type_name must reject invalid quoted type {quoted:?}"
            );
            assert!(
                sanitize_sql_type_name(&format!("public.{quoted}"), grammar, true).is_none(),
                "{id:?} sanitize_sql_type_name must reject schema-qualified invalid quoted type {quoted:?}"
            );

            // `strip_expression_db_qualifiers` (:1713) — standalone and in dotted chain.
            for expr in [
                format!("({quoted} = 1)"),
                format!("(prod_db.public.{quoted} = 1)"),
                format!("(prod_db.public.orders.{quoted} = 1)"),
            ] {
                let stripped = strip_expression_db_qualifiers(&expr, grammar, keep);
                if let Some(ref s) = stripped {
                    assert!(
                        !s.contains("CANARY") && !s.contains(&overbound_ident),
                        "{id:?} strip_expression_db_qualifiers leaked invalid quoted ident in {s:?} (from {expr:?})"
                    );
                    assert!(s.contains('…'), "{id:?} rejected quoted ident must become `…`: {s:?}");
                    assert_eq!(
                        strip_expression_db_qualifiers(s, grammar, keep).as_deref(),
                        Some(s.as_str()),
                        "{id:?} strip_expression_db_qualifiers not idempotent on {s:?}"
                    );
                }

                // `redact_plan_expression_for_grammar` direct call (R47a-H2 repro).
                let expr_out = redact_plan_expression_for_grammar(&expr, grammar);
                assert!(
                    !expr_out.contains("CANARY") && !expr_out.contains(&overbound_ident),
                    "{id:?} redact_plan_expression_for_grammar leaked invalid quoted ident in {expr_out:?} (from {expr:?})"
                );
                assert!(
                    expr_out.contains('…'),
                    "{id:?} redact_plan_expression_for_grammar must emit `…`: {expr_out:?}"
                );
                assert_eq!(
                    redact_plan_expression_for_grammar(&expr_out, grammar),
                    expr_out,
                    "{id:?} redact_plan_expression_for_grammar not idempotent on {expr_out:?}"
                );
            }
        }

        // 3. Coordinator condition 3: backslash-ambiguous literal before DB-qualified name never leaks `prod_db`
        //    and is idempotent on all 6 engines.
        for tricky in [
            "x = 'C:\\' AND prod_db.public.orders.k = 1 AND y = '",
            "x = 'C:\\' AND y = ' AND prod_db.public.orders.k = 1",
        ] {
            let plan = PortablePlan {
                engine: id.clone(),
                kind: PlanKind::Estimated,
                statement: None,
                total_cost: 1.0,
                root: PlanNode {
                    id: 0,
                    names: PlanNodeNames::default(),
                    op: policy.plan_profile().plan_operators[0].to_owned(),
                    kind: NodeKind::Scan,
                    detail: None,
                    object: None,
                    index: None,
                    seek_predicate: None,
                    predicate: Some(tricky.into()),
                    est_rows: 1.0,
                    est_executions: 1.0,
                    act_rows: None,
                    act_executions: None,
                    rows_read: None,
                    table_rows: None,
                    subtree_cost: 1.0,
                    self_cost: 1.0,
                    act_time_ms: None,
                    runtime: None,
                    warnings: vec![],
                    props: Default::default(),
                    facts: PlanNodeFacts::default(),
                    children: vec![],
                },
                warnings: vec![],
                index_hints: vec![],
                props: Default::default(),
                facts: PlanFacts::default(),
                raw: None,
                insights: None,
                view: None,
            };
            let once = culprit_plans::redact::redact_portable_plan(&plan, policy, None);
            let pred = once.root.predicate.as_deref().unwrap_or("");
            assert!(
                !pred.contains("prod_db"),
                "{id:?} backslash-ambiguous literal leaked prod_db in {pred:?} (from {tricky:?})"
            );
            let twice = culprit_plans::redact::redact_portable_plan(&once, policy, None);
            assert_eq!(twice.root.predicate, once.root.predicate, "{id:?} not idempotent on {pred:?}");
        }
    }

    // 4. R46a-M4 + R47a-M1 (2nd half): U+2028/U+2029 inside quoted identifiers on operator lines withhold
    //    and never emit raw U+2028/U+2029 or trailing payload.
    let pg = roster.require(&crate::engine_ids::POSTGRES).unwrap().plan_policy();
    let yb = roster.require(&crate::engine_ids::YUGABYTE).unwrap().plan_policy();
    let mysql = roster.require(&crate::engine_ids::MYSQL).unwrap().plan_policy();
    let sqlite = roster.require(&crate::engine_ids::SQLITE).unwrap().plan_policy();
    let ch = roster.require(&crate::engine_ids::CLICKHOUSE).unwrap().plan_policy();
    let mssql = roster.require(&crate::engine_ids::MSSQL).unwrap().plan_policy();

    for sep in ['\u{2028}', '\u{2029}'] {
        for (label, policy, raw) in [
            ("pg", pg, format!("Seq Scan on \"orders{sep}prod_billing_srv\"  (cost=0.00..1.00 rows=1 width=4)")),
            ("mysql", mysql, format!("-> Table scan on `orders{sep}prod_billing_srv`  (cost=1.0 rows=1)")),
            ("sqlite", sqlite, format!("|--SCAN \"orders{sep}prod_billing_srv\"")),
            ("clickhouse", ch, format!("ReadFromMergeTree (\"orders{sep}prod_billing_srv\")")),
        ] {
            let out = crate::redact::redact_native_in(&raw, policy);
            assert!(
                !out.contains(sep) && !out.contains("prod_billing_srv"),
                "{label} operator line leaked U+{:04X} or payload in {out:?}",
                sep as u32
            );
            assert_eq!(crate::redact::redact_native_in(&out, policy), out);
        }
    }

    // 5. R47a-L1 (Showplan): oversized bracketed identifier rejected to `…` without huge allocation.
    let huge_ident = format!("[{}]", "a".repeat(20_000));
    let huge_xml = format!(
        r#"<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements><StmtSimple><QueryPlan><RelOp NodeId="0" PhysicalOp="Index Scan" LogicalOp="Index Scan"><IndexScan><Object Table="{huge_ident}" /></IndexScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    );
    let redacted_huge_xml = crate::redact::redact_native_in(&huge_xml, mssql);
    assert!(
        !redacted_huge_xml.contains(&"a".repeat(129)) && redacted_huge_xml.contains(r#"Table="…""#),
        "Showplan must withhold oversized bracketed identifier to `…`: {redacted_huge_xml}"
    );

    // 6. R46b-M1 (`USING` relation vs `USING (` column list), R46b-M2 item 1 (ONE `…` for dropped leading
    //    parts, idempotency, `?` adjacent to `.`), R46b-M2 item 3 (multiple `)` before `.`), and
    //    Coordinator condition 2 (PG & YB jsonb `?`, `?|`, `?&` operators).
    for (name, policy) in [("postgres", pg), ("yugabyte", yb)] {
        for (expr, qualified) in [
            (
                "(DELETE FROM a USING canary_db.public.orders WHERE id = 1)",
                "(DELETE FROM a USING ….public.orders WHERE id = 1)",
            ),
            (
                "(MERGE INTO a USING canary_db.public.orders ON a.id = 1)",
                "(MERGE INTO a USING ….public.orders ON a.id = 1)",
            ),
        ] {
            assert_eq!(
                culprit_model::plan::strip_expression_db_qualifiers(
                    expr,
                    policy.grammar(),
                    policy.plan_ident_keep_parts()
                )
                .as_deref(),
                Some(qualified)
            );
            let out = crate::redact::redact_native_in(&format!("Filter: {expr}"), policy);
            assert_eq!(out, "Filter: (…");
            assert_eq!(crate::redact::redact_native_in(&out, policy), out);
        }
        assert_eq!(
            crate::redact::redact_native_in("Filter: (SELECT 1 FROM a JOIN b USING (id))", policy),
            "Filter: (SELECT ? FROM a JOIN b USING (id))"
        );
        assert_eq!(
            crate::redact::redact_native_in("Filter: (srv.cat.prod_db.public.orders.k = 1)", policy),
            "Filter: (….public.orders.k = ?)"
        );
        assert_eq!(
            crate::redact::redact_native_in("Filter: (….public.orders.k = ?)", policy),
            "Filter: (….public.orders.k = ?)"
        );
        assert_eq!(
            crate::redact::redact_native_in("Filter: (….prod_db.public.orders.k = 1)", policy),
            "Filter: (….public.orders.k = ?)"
        );
        assert_eq!(
            crate::redact::redact_native_in("Filter: (….….public.orders.k = 1)", policy),
            "Filter: (….public.orders.k = ?)"
        );
        assert_eq!(
            crate::redact::redact_native_in("Filter: (EXISTS (SELECT 1 FROM ?.prod_db.public.orders))", policy),
            "Filter: (EXISTS (SELECT ? FROM ….public.orders))"
        );
        assert_eq!(
            crate::redact::redact_native_in("Filter: (((prod_db.public.orders)).k = 1)", policy),
            "Filter: (((….public.orders)).k = ?)"
        );
        assert_eq!(
            crate::redact::redact_native_in("Filter: (SELECT prod_db..* FROM t)", policy),
            "Filter: (SELECT ….* FROM t)"
        );
        assert_eq!(
            crate::redact::redact_native_in("Filter: (SELECT ….* FROM t)", policy),
            "Filter: (SELECT ….* FROM t)"
        );
        // PG & YB jsonb operators `?`, `?|`, `?&` survive with literals masked and pass Pass 2 unchanged.
        for (raw, expected) in [
            ("Filter: (data ? 'secret_k')", "Filter: (data ? '?')"),
            ("Filter: (data ?| array['secret_a','secret_b'])", "Filter: (data ?| array['?','?'])"),
            ("Filter: (t.data ?& array['secret_a'])", "Filter: (t.data ?& array['?'])"),
        ] {
            let pass1 = crate::redact::redact_native_in(raw, policy);
            assert_eq!(pass1, expected, "{name} jsonb operator mangled/withheld: {raw:?} -> {pass1:?}");
            let pass2 = crate::redact::redact_native_in(&pass1, policy);
            assert_eq!(pass2, pass1, "{name} jsonb operator not idempotent: {pass1:?} -> {pass2:?}");
        }
    }

    // MySQL 1-part keep_parts: USING, multi-paren, `?.prod_db.orders`, and `prod_db.2026orders.k` idempotency.
    let delete = "(DELETE FROM a USING canary_db.orders WHERE id = 1)";
    assert_eq!(
        culprit_model::plan::strip_expression_db_qualifiers(delete, mysql.grammar(), mysql.plan_ident_keep_parts())
            .as_deref(),
        Some("(DELETE FROM a USING ….orders WHERE id = 1)")
    );
    let out = crate::redact::redact_native_in(&format!("-> Filter: {delete}"), mysql);
    assert_eq!(out, "-> Filter: (…");
    assert_eq!(crate::redact::redact_native_in(&out, mysql), out);
    assert_eq!(
        crate::redact::redact_native_in("-> Filter: (EXISTS (SELECT 1 FROM ?.prod_db.orders))", mysql),
        "-> Filter: (EXISTS (SELECT ? FROM ….orders))"
    );
    assert_eq!(
        crate::redact::redact_native_in("-> Filter: ((((prod_db.orders))).k = 1)", mysql),
        "-> Filter: ((((….orders))).k = ?)"
    );
    let mysql_digit = crate::redact::redact_native_in(
        "-> Index lookup on orders using ix (prod_db.2026orders.k = 1)  (cost=1.0 rows=1)",
        mysql,
    );
    assert_eq!(mysql_digit, "-> Index lookup on orders using ix (….k = ?)  (cost=1.0 rows=1)");
    assert_eq!(crate::redact::redact_native_in(&mysql_digit, mysql), mysql_digit);
    let mysql_q = "-> Index lookup on orders using ix (?.k = ?)  (cost=1.0 rows=1)";
    assert_eq!(crate::redact::redact_native_in(mysql_q, mysql), mysql_q);
}
