//! Rule S9 failing-first corpus: expression entry point (no statement lead required).

use super::{all_engines, assert_expr_clean, grammar_of};
use crate::redact::{RedactLimit, redact_expression_checked, redact_expression_for_grammar};
use culprit_model::sql::{MAX_REDACT_INPUT_BYTES, MAX_REDACT_PAREN_DEPTH, MAX_REDACT_TOKENS};

#[test]
fn s9_expressions_mask_values_allow_parenthesized_subqueries_and_withhold_cut_clauses_or_semicolons() {
    for engine in all_engines() {
        let grammar = grammar_of(&engine);
        assert_eq!(redact_expression_for_grammar("total > 0", grammar), "total > ?", "{engine:?}");
        // Acceptance A1: IS NULL / IS NOT NULL stay intact in expressions (index filters, predicates), while
        // NULL in value positions is masked.
        assert_eq!(
            redact_expression_for_grammar("col IS NOT NULL AND other IS NULL AND fallback = NULL", grammar),
            "col IS NOT NULL AND other IS NULL AND fallback = ?",
            "{engine:?}"
        );
        assert_eq!(
            assert_expr_clean(&engine, "email = 'alice@corp.test' AND qty = 42", &["alice", "42"]),
            "email = '?' AND qty = ?",
            "{engine:?}"
        );
        assert_eq!(
            assert_expr_clean(&engine, "format(created_at, 'yyyy-MM-dd') = '2026-01-01'", &["yyyy", "2026"]),
            "format(created_at, '?') = '?'",
            "{engine:?}"
        );
        assert_eq!(
            assert_expr_clean(&engine, "replace(code, 'a', 'b') = 'x'", &["'a'", "'b'", "'x'"]),
            "replace(code, '?', '?') = '?'",
            "{engine:?}"
        );
        let expected_exists = if grammar.two_part_relation_leads_with_database {
            "EXISTS (SELECT ? FROM other WHERE other.id = ….id AND other.tok = '?')"
        } else {
            "EXISTS (SELECT ? FROM other WHERE other.id = t.id AND other.tok = '?')"
        };
        assert_eq!(
            assert_expr_clean(
                &engine,
                "EXISTS (SELECT 1 FROM other WHERE other.id = t.id AND other.tok = 'SECRET')",
                &["SECRET"],
            ),
            expected_exists,
            "{engine:?}"
        );
        assert_eq!(
            assert_expr_clean(&engine, "x = 1; SET app.token = SECRET", &["SECRET", "SET"]),
            "x = ?…",
            "{engine:?}"
        );

        let oversize = "a".repeat(MAX_REDACT_INPUT_BYTES + 1);
        assert_eq!(redact_expression_checked(&oversize, grammar), Err(RedactLimit::InputTooLarge), "{engine:?}");
        assert_eq!(redact_expression_for_grammar(&oversize, grammar), "…", "{engine:?}");

        let deep = format!("{}1{}", "(".repeat(MAX_REDACT_PAREN_DEPTH + 1), ")".repeat(MAX_REDACT_PAREN_DEPTH + 1));
        assert_eq!(redact_expression_checked(&deep, grammar), Err(RedactLimit::NestingTooDeep), "{engine:?}");
        assert_eq!(redact_expression_for_grammar(&deep, grammar), "…", "{engine:?}");

        let many = format!("{}1", "a+".repeat(MAX_REDACT_TOKENS + 1));
        assert_eq!(redact_expression_checked(&many, grammar), Err(RedactLimit::TooManyTokens), "{engine:?}");
        assert_eq!(redact_expression_for_grammar(&many, grammar), "…", "{engine:?}");
    }

    // MSSQL bracketed expression, implicit EXEC cut, and OPENQUERY external function cut.
    let mssql = crate::engine_ids::MSSQL;
    assert_eq!(
        assert_expr_clean(&mssql, "[dbo].[orders].[status] = N'open'", &["open", "dbo"]),
        "….[orders].[status] = '?'"
    );
    assert_expr_clean(&mssql, "x = 1 EXEC dbo.p SECRET", &["SECRET", "dbo.p"]);
    assert_eq!(assert_expr_clean(&mssql, "OPENQUERY(prod_srv, 'SELECT 1')", &["prod_srv"]), "…");
    // R42a-C4 in expression entry: any-depth cut clauses withhold inside parentheses too.
    assert_expr_clean(&mssql, "(DATA_SOURCE = prod_secret_datasource)", &["prod_secret_datasource"]);
    assert_expr_clean(&mssql, "(CREDENTIAL = prod_secret_cred)", &["prod_secret_cred"]);

    // Backslash mode disagreement withholds from the ambiguous span.
    for engine in [crate::engine_ids::POSTGRES, crate::engine_ids::YUGABYTE, crate::engine_ids::MYSQL] {
        assert_eq!(assert_expr_clean(&engine, r"x = 'a\'b' AND y = 'SECRET'", &["SECRET"]), "x = …", "{engine:?}");
    }
}
