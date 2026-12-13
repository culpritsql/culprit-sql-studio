//! Rule S9 failing-first corpus: expression entry point (no statement lead required).

use super::{all_engines, assert_expr_clean, grammar_of};
use culprit_model::sql::{MAX_REDACT_INPUT_BYTES, MAX_REDACT_PAREN_DEPTH, MAX_REDACT_TOKENS};
use culprit_model::sql::{RedactLimit, redact_expression_checked, redact_expression_for_grammar};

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
        // A two-part column keeps its table/alias even when a relation would drop its database.
        let expected_exists = "EXISTS (SELECT ? FROM other WHERE other.id = t.id AND other.tok = '?')";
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
    let mssql = culprit_portable_roster::engine_ids::MSSQL;
    assert_eq!(
        assert_expr_clean(&mssql, "[private_db].[dbo].[orders].[status] = N'open'", &["open", "private_db"]),
        "….[dbo].[orders].[status] = '?'"
    );
    assert_expr_clean(&mssql, "x = 1 EXEC dbo.p SECRET", &["SECRET", "dbo.p"]);
    assert_eq!(assert_expr_clean(&mssql, "OPENQUERY(prod_srv, 'SELECT 1')", &["prod_srv"]), "…");
    // R42a-C4 in expression entry: any-depth cut clauses withhold inside parentheses too.
    assert_expr_clean(&mssql, "(DATA_SOURCE = prod_secret_datasource)", &["prod_secret_datasource"]);
    assert_expr_clean(&mssql, "(CREDENTIAL = prod_secret_cred)", &["prod_secret_cred"]);

    // Backslash mode disagreement withholds from the ambiguous span.
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MYSQL,
    ] {
        assert_eq!(assert_expr_clean(&engine, r"x = 'a\'b' AND y = 'SECRET'", &["SECRET"]), "x = …", "{engine:?}");
    }
}

#[test]
fn s9_round43b_c2_parenthesized_non_template_statements_and_copy_withhold_while_ordinary_names_stay() {
    // Positive cases on all 6 engines: ordinary column names and function calls inside parens stay intact.
    for engine in all_engines() {
        let grammar = grammar_of(&engine);
        assert_eq!(redact_expression_for_grammar("(set = 1)", grammar), "(set = ?)", "{engine:?}");
        assert_eq!(redact_expression_for_grammar("(grant + 1)", grammar), "(grant + ?)", "{engine:?}");
        assert_eq!(
            redact_expression_for_grammar("(replace(code, 'a', 'b') = 'x')", grammar),
            "(replace(code, '?', '?') = '?')",
            "{engine:?}"
        );
        // Parenthesized non-subquery statements must withhold across all 6 engines.
        assert_expr_clean(&engine, "(CREATE USER secret_user)", &["secret_user"]);
        assert_expr_clean(&engine, "(CREATE TABLE secret_tbl (a INT))", &["secret_tbl"]);
        assert_expr_clean(&engine, "(INSERT INTO secret_tbl VALUES (1))", &["secret_tbl"]);
    }

    // Exact R43b-C2 repros on their declaring engines.
    assert_expr_clean(
        &culprit_portable_roster::engine_ids::MSSQL,
        "(EXEC sp_secret secret_arg)",
        &["sp_secret", "secret_arg"],
    );
    assert_expr_clean(&culprit_portable_roster::engine_ids::SQLITE, "(PRAGMA key = secret_key)", &["secret_key"]);

    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::CLICKHOUSE,
    ] {
        assert_expr_clean(&engine, "(GRANT ALL ON orders TO secret_role)", &["secret_role"]);
        assert_expr_clean(&engine, "(SET search_path = secret_schema)", &["secret_schema"]);
        assert_expr_clean(&engine, "(a = 1 AND (SET search_path = secret_schema))", &["secret_schema"]);
    }

    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        assert_expr_clean(&engine, "COPY (SELECT id FROM t) TO secret_dest", &["secret_dest"]);
        assert_expr_clean(&engine, "COPY FROM secret_file", &["secret_file"]);
    }
}
