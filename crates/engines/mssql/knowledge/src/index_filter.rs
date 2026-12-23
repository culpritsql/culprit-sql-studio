//! The optimizer distinguishes a parameterized comparison from a literal index predicate.
use culprit_check_kit::index_filter::compared_to;
use culprit_mssql_portable::filter_grammar;

/// A parameter can take a value outside the filtered index, even with a matching key shape.
pub fn parameterizes(text: &str, table: &str, conditions: &[(String, String)]) -> bool {
    culprit_check_kit::index_filter::matches_predicate(filter_grammar(), table, text, conditions, |value, _| {
        is_parameter(value)
    })
}

fn is_parameter(value: &str) -> bool {
    value.starts_with('@') && value.len() > 1
}

/// SQL Server can parameterize an equality or use a national string literal.
pub(crate) fn compares_to_value(
    grammar: &culprit_model::GrammarProfile,
    text: &str,
    table: &str,
    column: &str,
) -> bool {
    compared_to(grammar, text, table, column, |value| {
        is_parameter(value) || culprit_check_kit::index_filter::is_literal(value) || value.starts_with("n'")
    })
}

#[cfg(test)]
mod tests {
    use super::filter_grammar;
    use culprit_check_kit::index_filter::{compared_to, same_literal};
    use culprit_check_kit::index_filter::{filter_equalities, fits_index_filter_parts, matches};

    #[test]
    fn literal_and_parameter_comparisons_enable_lookup_evidence_but_column_comparisons_do_not() {
        let compared = |sql| super::compares_to_value(filter_grammar(), sql, "orders", "channel");
        assert!(compared("SELECT total FROM shop.orders WHERE channel = @channel"));
        assert!(compared("SELECT total FROM shop.orders WHERE channel = 2"));
        assert!(compared("SELECT total FROM shop.orders WHERE channel = N'email'"));
        assert!(!compared("SELECT total FROM shop.orders WHERE channel = previous_channel"));
        assert!(!compared("SELECT total FROM shop.orders WHERE previous_channel = 2 /* channel = @x */"));
    }

    #[test]
    fn unicode_column_operands_remain_unknown_without_panicking_or_hiding_a_supported_equality() {
        for column in ["名称", "café", "名称1", "café1"] {
            let query = format!("SELECT * FROM shop.orders WHERE [{column}] = tenant");
            for literal in ["'acme'", "1"] {
                let filter = format!("tenant = {literal}");
                assert!(!matches(filter_grammar(), "orders", &filter, &query));
                assert!(matches(filter_grammar(), "orders", &filter, &format!("{query} AND tenant = {literal}")));
            }
        }
        for column in ["名tenant", "tenant名"] {
            let query = format!("SELECT * FROM shop.orders WHERE [{column}] = 1");
            assert!(!matches(filter_grammar(), "orders", "tenant = 1", &query));
        }
        assert!(matches(filter_grammar(), "orders", "名称 = 1", "SELECT * FROM shop.orders WHERE [名称] = 1"));
    }

    #[test]
    fn string_literals_with_spaces_keywords_operators_and_escaped_quotes_match_cleanly() {
        assert_eq!(
            filter_equalities("([status]=N'in progress' AND [kind]='a and b' AND [tag]='x=y' AND [note]='it''s ok')"),
            Some(vec![
                ("status".into(), "N'in progress'".into()),
                ("kind".into(), "'a and b'".into()),
                ("tag".into(), "'x=y'".into()),
                ("note".into(), "'it''s ok'".into()),
            ])
        );
        let query = "SELECT * FROM dbo.orders WHERE status = N'in progress' AND 'a and b' = kind AND tag = 'x=y' AND ('it''s ok') = note";
        assert!(matches(
            filter_grammar(),
            "orders",
            "([status]=N'in progress' AND [kind]='a and b' AND [tag]='x=y' AND [note]='it''s ok')",
            query
        ));
    }

    #[test]
    fn non_equality_operators_without_spaces_and_comment_or_string_decoys_do_not_match() {
        for filter in ["status!=1", "status<=1", "status>=1", "status<>1"] {
            assert_eq!(filter_equalities(filter), None, "{filter} is not an equality predicate");
        }
        assert!(!matches(
            filter_grammar(),
            "orders",
            "status = 0",
            "SELECT 'status = 0' FROM dbo.orders WHERE status != 0"
        ));
        assert!(!matches(
            filter_grammar(),
            "orders",
            "status = 0",
            "SELECT * FROM dbo.orders /* status = 0 */ WHERE status = 1"
        ));
        assert!(!matches(
            filter_grammar(),
            "orders",
            "status = 0",
            "SELECT * FROM dbo.orders -- status = 0\nWHERE status = 1"
        ));
        assert!(!matches(filter_grammar(), "orders", "n = 'x'", "SELECT * FROM dbo.orders WHERE 'x' = N'open'"));
        assert!(matches(
            filter_grammar(),
            "orders",
            "status = 'open'",
            "SELECT * FROM dbo.orders WHERE CASE WHEN'open' = status THEN 1 ELSE 0 END = 1"
        ));
    }

    #[test]
    fn ambiguous_operands_or_aliases_do_not_prove_a_literal_filter() {
        let covers = |query| matches(filter_grammar(), "orders", "status = 0", query);
        assert!(covers("SELECT * FROM orders o WHERE [o].[status] = (0)"));
        assert!(!covers(r#"SELECT * FROM orders o WHERE o."status" = 0"#));
        assert!(!covers("SELECT * FROM orders o WHERE o.status = 0 + 1"));
        assert!(!covers("SELECT * FROM orders o WHERE EXISTS (SELECT 1 FROM invoices o WHERE o.status = 0)"));
        assert!(!covers("SELECT * FROM orders o WHERE o.status = 0 AND note = 'unfinished"));
    }

    #[test]
    fn fits_index_filter_prefers_pre_redaction_facts_and_falls_back_to_statement_matching() {
        let filter = Some("([status]=(0))");
        assert!(fits_index_filter_parts(
            filter_grammar(),
            "orders",
            filter,
            None,
            &[("q1", "SELECT * FROM dbo.orders WHERE status = 0")]
        ));
        assert!(!fits_index_filter_parts(filter_grammar(), "orders", filter, None, &[]));
        assert!(fits_index_filter_parts(filter_grammar(), "orders", None, None, &[]));

        let facts = culprit_model::catalog::IndexFilterFacts {
            fingerprint: "fp1".into(),
            equalities: Some(vec![("status".into(), "0".into())]),
            matching_queries: vec!["q1".into()],
        };
        assert!(fits_index_filter_parts(
            filter_grammar(),
            "orders",
            filter,
            Some(&facts),
            &[("q1", "SELECT * FROM dbo.orders WHERE status = ?")]
        ));
        assert!(!fits_index_filter_parts(
            filter_grammar(),
            "orders",
            filter,
            Some(&facts),
            &[("q2", "SELECT * FROM dbo.orders WHERE status = 0")]
        ));
    }

    #[test]
    fn a_parameter_compared_on_either_side() {
        let passes = |text| crate::index_filter::parameterizes(text, "t", &[("is_deleted".into(), "0".into())]);
        assert!(passes("select id from [t] where (([a] = @p0) and ([is_deleted] = @par1))"));
        assert!(passes("SELECT id FROM t WHERE @deleted = t.is_deleted"));
        assert!(!passes("SELECT id FROM t WHERE is_deleted = 0 AND a = @p"));
        assert!(!passes("SELECT id FROM t WHERE is_deleted >= @p"));
        assert!(!passes("SELECT id FROM t WHERE was_is_deleted = @p"));
        assert!(!passes("SELECT id FROM t WHERE @p <= is_deleted"));
    }

    #[test]
    fn a_literal_compared_on_either_side() {
        let fits = |text: &str, literal: &str| {
            compared_to(culprit_mssql_portable::filter_grammar(), text, "t", "status", |v| same_literal(v, literal))
        };
        assert!(fits("SELECT id FROM t WHERE [t].[status] = N'open' AND a = @p", "'open'"));
        assert!(fits("SELECT id FROM t WHERE 'open' = status", "N'open'"));
        assert!(fits("SELECT id FROM t WHERE (status = (2))", "2"));
        assert!(fits("SELECT id FROM t WHERE status=2.0", "(2)"));
        assert!(!fits("SELECT id FROM t WHERE status = 'closed'", "'open'"));
        assert!(!fits("SELECT id FROM t WHERE status = @p", "'open'"));
        assert!(!fits("SELECT id FROM t WHERE status >= 2", "2"));
        assert!(!fits("SELECT id FROM t WHERE 2 <= status", "2"));
        assert!(!fits("SELECT id FROM t WHERE a = 2", "2"));
    }

    // A staging scan's dispatch_intents: a join compares the other table's is_deleted with a value, not this one's. A column
    // qualified by this table, or by the alias the statement gives it, is this table's.
    #[test]
    fn a_column_qualified_by_another_table_is_that_tables() {
        let deleted = |text: &str| {
            compared_to(culprit_mssql_portable::filter_grammar(), text, "dispatch_intents", "is_deleted", |v| {
                same_literal(v, "0")
            })
        };
        assert!(!deleted(
            "select [i].[id] from [app].[call_sessions] left join [app].[dispatch_intents] on [app].[dispatch_intents].[call_session_id] = [app].[call_sessions].[id] where [app].[call_sessions].[is_deleted] = 0"
        ));
        assert!(deleted("select id from [app].[dispatch_intents] where [app].[dispatch_intents].[is_deleted] = 0"));
        assert!(deleted(
            "select i.id from app.call_sessions s join app.dispatch_intents i on i.call_session_id = s.id where i.is_deleted = 0"
        ));
        assert!(!deleted(
            "select i.id from app.call_sessions s join app.dispatch_intents i on i.call_session_id = s.id where s.is_deleted = 0"
        ));
        assert!(deleted("select id from dispatch_intents where is_deleted = 0"));
    }

    #[test]
    fn only_a_named_variable_is_a_parameter() {
        assert!(super::is_parameter("@p0"));
        assert!(!super::is_parameter("10"));
        assert!(!super::is_parameter("@"));
    }
}
