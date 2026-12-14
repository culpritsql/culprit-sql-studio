use crate as culprit_portable_roster;
use culprit_model::sql::{ColumnSort, SortDirection, TablePreviewOptions};

fn options(filter: &str) -> TablePreviewOptions {
    TablePreviewOptions {
        schema: "app".into(),
        table: "orders".into(),
        filter: Some(filter.into()),
        order: None,
        limit: 100,
    }
}

#[test]
fn every_engine_keeps_filters_inside_a_bounded_read() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        for filter in [
            "status = 'open' AND amount > 100",
            "id IN (1, 2, 3)",
            "note = '; UNION SELECT'",
            "id > 1 -- a comment",
            "(id > 1 OR id IS NULL)",
        ] {
            let sql =
                culprit_model::sql::table_preview_sql_for_grammar(fixture_owner.grammar(), &options(filter)).unwrap();
            assert!(culprit_model::sql::reads_only_for_grammar(&sql, fixture_owner), "{engine:?}: {sql}");
            assert!(culprit_model::sql::single_statement_for_grammar(&sql, fixture_owner.grammar()).is_ok());
            assert!(sql.contains("TOP (100)") || sql.ends_with("LIMIT 100"));
        }
    }
}

#[test]
fn predicates_cannot_escape_into_statements_or_remove_the_limit() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        for filter in [
            "1=1); DELETE FROM orders; --",
            "1=1) UNION ALL SELECT * FROM orders WHERE (1=1",
            "id = 1 LIMIT 1000000000",
            "id = 1 ORDER BY id",
            "(id = 1",
            "id = 1 /*",
        ] {
            assert!(
                culprit_model::sql::table_preview_sql_for_grammar(fixture_owner.grammar(), &options(filter)).is_err(),
                "{engine:?} accepted {filter}"
            );
        }
    }
}

#[test]
fn catalog_identifiers_keep_their_leading_and_trailing_spaces() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let mut options = options("");
        options.schema = " schema ".into();
        options.table = " table ".into();
        options.order = Some(ColumnSort { column: " key ".into(), direction: SortDirection::Asc });
        let sql = culprit_model::sql::table_preview_sql_for_grammar(fixture_owner.grammar(), &options).unwrap();
        for identifier in [" schema ", " table ", " key "] {
            assert!(sql.contains(identifier), "{engine:?} changed the identifier: {sql}");
        }
        assert!(culprit_model::sql::reads_only_for_grammar(&sql, fixture_owner), "{engine:?}: {sql}");
    }
}

#[test]
fn identifiers_are_quoted_and_limits_are_bounded() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let mut options = options("");
        options.table = "odd\"`]table".into();
        options.order = Some(ColumnSort { column: "odd\"`]column".into(), direction: SortDirection::Desc });
        options.limit = usize::MAX;
        let sql = culprit_model::sql::table_preview_sql_for_grammar(fixture_owner.grammar(), &options).unwrap();
        assert!(sql.contains(&fixture_owner.spec().dialect().quote(&options.table).unwrap()));
        assert!(
            sql.contains(&format!("ORDER BY {} DESC", fixture_owner.spec().dialect().quote("odd\"`]column").unwrap()))
        );
        assert!(!sql.contains(&usize::MAX.to_string()));
    }
}
