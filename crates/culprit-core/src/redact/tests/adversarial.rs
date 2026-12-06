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
