//! Desktop admission is stricter than the offline editor's display hint.
use culprit_model::ResolvedEngine;
use culprit_model::sql::{PreparedEditorSql, prepare_editor_sql};

pub(super) fn prepare(sql: &str, engine: ResolvedEngine) -> PreparedEditorSql {
    prepare_editor_sql(sql, engine.grammar(), |statement| {
        engine.abilities().writes || culprit_model::sql::reads_only_for_grammar(statement, engine)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_portable_roster::engine_ids;

    #[test]
    fn splits_only_outside_the_admitted_engines_literals_and_client_directives() {
        let roster = culprit_portable_roster::builtin_roster();
        for (engine, statement, separator) in [
            (engine_ids::MSSQL, r"SELECT 'C:\' AS [a]];b]", "\nGO 2 -- batch\n"),
            (engine_ids::MSSQL, "SELECT 'a\nGO 2 -- part of the value\nb'", "\nGO 2 -- batch\n"),
            (engine_ids::POSTGRES, r"SELECT E'a\';b' AS p, '<table>'", ";\n"),
            (engine_ids::YUGABYTE, "SELECT $$a;\nGO\n<column>$$", ";\n"),
            (engine_ids::MYSQL, r"SELECT 'a\';b' AS `a;b`", ";\n"),
            (engine_ids::SQLITE, r"SELECT 'C:\' AS `a;b`", ";\n"),
            (engine_ids::CLICKHOUSE, r"SELECT 'a\';b'", ";\n"),
        ] {
            let engine = roster.require(&engine).unwrap();
            let sql = format!("{statement}{separator}SELECT 2;");
            let prepared = prepare(&sql, engine);
            assert_eq!(prepared.statements, [statement, "SELECT 2"], "{}", engine.id());
            assert!(prepared.can_open, "{}", engine.id());
        }
    }

    #[test]
    fn skips_configuration_comments_and_non_sql_templates_but_keeps_real_statements() {
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&engine_ids::MYSQL).unwrap();
        let sql = "[mysqld]
performance_schema=ON

-- Example
ALTER TABLE <table_name> DROP COLUMN <column>;
            OPTION (RECOMPILE);
SELECT '<table>…'; -- no further SQL";
        assert_eq!(prepare(sql, engine).statements, ["SELECT '<table>…'"]);
        assert!(prepare("-- hold; SELECT 1;", engine).statements.is_empty());
    }

    #[test]
    fn client_directives_belong_to_the_selected_grammar_and_preserve_literal_contents() {
        let roster = culprit_portable_roster::builtin_roster();
        let server = roster.require(&engine_ids::MYSQL).unwrap();
        let statement = "SELECT 'left\n[mysqld]\nx=1\nright'";
        assert_eq!(prepare(statement, server).statements, [statement]);
        let script = "SELECT 1\nGO\nSELECT 2";
        assert_eq!(prepare(script, server).statements, [script]);
        let other = roster.require(&engine_ids::MSSQL).unwrap();
        let quoted = "SELECT\n[mysqld]\nFROM settings";
        assert_eq!(prepare(quoted, other).statements, [quoted]);
    }

    #[test]
    fn does_not_offer_a_write_on_a_read_only_engine() {
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&engine_ids::SQLITE).unwrap();
        assert!(!prepare("SELECT 1; DELETE FROM orders;", engine).can_open);
    }
}
