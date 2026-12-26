//! SQL Server statement inspection helpers built on the engine's own grammar profile.

use culprit_model::sql::{lexer::readings_for_grammar, statement_body_for_grammar};

#[cfg(test)]
fn has_mssql_recompile_hint(text: &str) -> bool {
    crate::GRAMMAR.compilation_recheck_directive.as_ref().is_some_and(|directive| {
        culprit_model::sql::has_compilation_directive(text, crate::filter_grammar(), directive)
    })
}

pub fn mssql_statistics_target(sql: &str) -> Option<String> {
    // The first word tells every other statement, however long it is.
    let sql = statement_body_for_grammar(sql, crate::filter_grammar());
    if !sql.get(.."update".len()).is_some_and(|verb| verb.eq_ignore_ascii_case("update")) {
        return None;
    }
    let readings = readings_for_grammar(sql, crate::filter_grammar()).ok()?;
    crate::mssql_statistics_target_for_readings(&readings)
}

#[cfg(test)]
mod tests {
    use super::{has_mssql_recompile_hint, mssql_statistics_target};
    use crate::mark_mssql_statements;

    fn mark(sql: &str) -> String {
        mark_mssql_statements(sql, "/* culprit */")
    }

    #[test]
    fn statistics_maintenance_is_code_not_a_table_name_or_comment() {
        for (text, table) in [
            ("UPDATE STATISTICS dbo.Orders WITH FULLSCAN", "Orders"),
            ("/* before */ UPDATE /* nested /* why */ */ STATISTICS [dbo].[Order Lines]", "Order Lines"),
            ("(@P1 int) UPDATE STATISTICS dbo.Orders", "Orders"),
            ("UPDATE STATISTICS [dbo].[set] WITH FULLSCAN", "set"),
            ("UPDATE STATISTICS #set WITH FULLSCAN", "#set"),
            ("UPDATE STATISTICS [dbo].[Order]]Lines]", "Order]Lines"),
        ] {
            assert_eq!(mssql_statistics_target(text).as_deref(), Some(table), "{text}");
        }
        for text in [
            "-- UPDATE STATISTICS dbo.Orders\nSELECT * FROM dbo.Orders",
            "SELECT 'UPDATE STATISTICS dbo.Orders'",
            "UPDATE statistics SET value = 1",
            "UPDATE statistics s SET value = 1",
            "UPDATE statistics AS s SET value = 1",
            "UPDATE statistics_log SET value = 1",
            "UPDATE STATISTICS",
            "UPDATE STATISTICS dbo.",
            "UPDATE STATISTICS dbo.Orders /* unclosed",
            "UPDATE STATISTICS \"dbo\".\"Orders\"",
        ] {
            assert_eq!(mssql_statistics_target(text), None, "{text}");
        }
    }

    #[test]
    fn a_recompile_hint_is_code_in_the_option_list() {
        for text in [
            "SELECT * FROM dbo.orders WHERE id = @P1 OPTION (RECOMPILE)",
            "select * from dbo.orders option (maxdop 1, /* why */ recompile, force order);",
            "SELECT * FROM dbo.orders OPTION (USE HINT ('DISABLE_PARAMETER_SNIFFING'), RECOMPILE)",
        ] {
            assert!(has_mssql_recompile_hint(text), "{text}");
        }
        for text in [
            "SELECT 'OPTION (RECOMPILE)' FROM dbo.orders",
            "SELECT \"OPTION (RECOMPILE)\", [RECOMPILE] FROM dbo.orders",
            "SELECT * FROM dbo.orders /* OPTION (RECOMPILE) */ OPTION (MAXDOP 1)",
            "SELECT * FROM dbo.orders -- OPTION (RECOMPILE)",
            "SELECT * FROM dbo.orders OPTION (USE HINT ('RECOMPILE'))",
            "SELECT * FROM dbo.orders OPTION (OPTIMIZE FOR (@RECOMPILE = 1))",
            "SELECT * FROM dbo.orders OPTION (RECOMPILE) /* unclosed",
        ] {
            assert!(!has_mssql_recompile_hint(text), "{text}");
        }
    }

    #[test]
    fn marks_every_statement_keyword() {
        assert_eq!(mark("SELECT a FROM t"), "SELECT /* culprit */ a FROM t");
        assert_eq!(
            mark("INSERT INTO t (a) SELECT a FROM s; DELETE FROM s;\nexec dbo.refresh"),
            "INSERT /* culprit */ INTO t (a) SELECT /* culprit */ a FROM s; DELETE /* culprit */ FROM s;\nexec /* culprit */ dbo.refresh"
        );
        assert_eq!(
            mark("MERGE t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET a = s.a;"),
            "MERGE /* culprit */ t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE /* culprit */ SET a = s.a;"
        );
        assert_eq!(mark("EXECUTE('SELECT 1')"), "EXECUTE /* culprit */('SELECT 1')");
        // A common table expression's statement is marked, and so is its own SELECT.
        assert_eq!(
            mark("WITH old AS (SELECT id FROM t WHERE done = 1) UPDATE old SET archived = 1"),
            "WITH old AS (SELECT /* culprit */ id FROM t WHERE done = 1) UPDATE /* culprit */ old SET archived = 1"
        );
        // A batch that declares first: the SELECT after it is the statement Query Store keeps.
        assert_eq!(
            mark(
                "DECLARE @since datetime2 = DATEADD(day, -1, SYSUTCDATETIME());\nSELECT COUNT(*) FROM t WHERE at > @since"
            ),
            "DECLARE @since datetime2 = DATEADD(day, -1, SYSUTCDATETIME());\nSELECT /* culprit */ COUNT(*) FROM t WHERE at > @since"
        );
    }

    #[test]
    fn never_marks_inside_strings_names_or_comments() {
        // The value written stays the person's.
        assert_eq!(mark("UPDATE t SET note = 'select'"), "UPDATE /* culprit */ t SET note = 'select'");
        assert_eq!(
            mark("UPDATE t SET note = N'it''s a delete'"),
            "UPDATE /* culprit */ t SET note = N'it''s a delete'"
        );
        assert_eq!(mark("-- delete me\nSELECT 1"), "-- delete me\nSELECT /* culprit */ 1");
        assert_eq!(
            mark("/* select /* nested update */ exec */ SELECT 1"),
            "/* select /* nested update */ exec */ SELECT /* culprit */ 1"
        );
        assert_eq!(
            mark("SELECT [select], [a]]update] FROM [delete]"),
            "SELECT /* culprit */ [select], [a]]update] FROM [delete]"
        );
        assert_eq!(mark(r#"SELECT "update" FROM t"#), r#"SELECT /* culprit */ "update" FROM t"#);
        assert_eq!(
            mark("SELECT @select, selected FROM #select"),
            "SELECT /* culprit */ @select, selected FROM #select"
        );
        assert_eq!(mark("SELECT t.exec FROM ##delete t"), "SELECT /* culprit */ t.exec FROM ##delete t");
    }

    #[test]
    fn leaves_text_without_a_statement_keyword_or_with_a_module_body_as_it_is() {
        for sql in [
            "DECLARE @x int = 1",
            "SET NOCOUNT ON",
            "TRUNCATE TABLE t",
            "CREATE PROCEDURE dbo.p AS SELECT 1",
            "create or alter view dbo.v as select a from t",
            "ALTER FUNCTION dbo.f() RETURNS TABLE AS RETURN (SELECT 1 AS a)",
            "CREATE TRIGGER tr ON t AFTER INSERT AS UPDATE t SET a = 1",
            // Text the lexer can't read is sent as written.
            "SELECT 'never closed",
        ] {
            assert_eq!(mark(sql), sql);
        }
    }
}
