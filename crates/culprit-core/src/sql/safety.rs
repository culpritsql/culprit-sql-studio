//! Core SQL admission uses the portable classifier and the roster-issued handle.
pub use culprit_model::sql::{
    check_for_grammar, read_only_statement_for_grammar, reads_only_for_grammar, single_statement_for_grammar,
    statement_spans,
};

/// The statement past the parameter declarations Query Store keeps in front of a parameterized one
/// (`(@P1 nvarchar(4000))UPDATE …` is an UPDATE); any other text as it is.
pub use culprit_model::sql::without_parameter_list;

/// Statements a driver, a pool or a framework sends around the application's own: transaction control (`BEGIN`,
/// `COMMIT`, `SAVEPOINT x`, `END`), session settings (`SET`, `USE`, `RESET`, `DISCARD ALL`), `SHOW`, `PRAGMA`, and the
/// keep-alive `SELECT 1` a pool checks a connection with. They count in the totals (a slow COMMIT is time the database
/// spent), but they aren't queries to tune or to batch: a loop in the application doesn't send them.
pub fn is_session_statement(text: &str) -> bool {
    let mut rest = text.trim_start();
    // Leading comments: `/* ping */ SELECT 1`, a driver's `-- keep-alive`.
    loop {
        if let Some(after) = rest.strip_prefix("/*") {
            rest = after.split_once("*/").map_or("", |(_, r)| r).trim_start();
        } else if let Some(after) = rest.strip_prefix("--") {
            rest = after.split_once('\n').map_or("", |(_, r)| r).trim_start();
        } else {
            break;
        }
    }
    let lower = rest.trim_end().trim_end_matches(';').trim_end().to_ascii_lowercase();
    // One statement only: `SET NOCOUNT ON; SELECT …` is the SELECT's batch.
    if lower.contains(';') {
        return false;
    }
    let first = lower.split(|c: char| !c.is_ascii_alphabetic()).next().unwrap_or("");
    if matches!(
        first,
        "begin"
            | "start"
            | "commit"
            | "rollback"
            | "savepoint"
            | "release"
            | "end"
            | "set"
            | "use"
            | "reset"
            | "discard"
            | "show"
            | "pragma"
    ) {
        // `START` begins a transaction; `SET` also starts `SET TRANSACTION` and session settings alike.
        return first != "start" || lower.starts_with("start transaction");
    }
    // A keep-alive: SELECT of one constant or parameter, nothing read.
    lower.strip_prefix("select").is_some_and(|value| {
        let value = value.trim();
        !value.is_empty()
            && (value.chars().all(|c| c.is_ascii_digit())
                || value == "?"
                || (value.starts_with('$') && value[1..].chars().all(|c| c.is_ascii_digit()))
                || value == "@@version"
                || value == "version()")
    })
}

#[cfg(test)]
mod tests {
    use super::{check_for_grammar, read_only_statement_for_grammar, reads_only_for_grammar};
    use crate::{Result, sql::StatementCheck};

    #[test]
    fn scoped_read_admission_signatures_require_the_engine_handle() {
        use crate::ResolvedEngine;

        let _: fn(&str, ResolvedEngine) -> bool = reads_only_for_grammar;
        let _: for<'sql> fn(&'sql str, ResolvedEngine) -> Result<&'sql str> = read_only_statement_for_grammar;
        let _: fn(&str, ResolvedEngine) -> StatementCheck = check_for_grammar;
    }

    #[test]
    fn reads_only_for_grammar_matches_the_admission_corpus() {
        let mut expected = [
            [
                true, false, false, false, false, false, false, false, false, false, false, false, false, true, false,
                false, true, true, false, false,
            ], // SQL Server
            [
                true, false, false, false, false, false, false, false, false, true, false, false, false, true, false,
                true, true, true, false, true,
            ], // PostgreSQL
            [
                true, false, false, false, false, false, false, false, false, true, false, false, false, true, false,
                true, true, true, false, true,
            ], // YugabyteDB
            [
                true, false, false, false, false, false, false, false, true, false, false, false, false, false, false,
                false, false, false, false, true,
            ], // MySQL
            [
                true, false, false, false, false, true, false, false, false, false, false, false, false, true, false,
                false, true, true, false, false,
            ], // SQLite
            [
                true, false, false, false, false, false, false, true, true, true, false, false, true, true, false,
                true, true, true, false, true,
            ], // ClickHouse
        ]
        .into_iter()
        .flatten();
        for owner in culprit_portable_roster::builtin_roster().engines() {
            let engine = owner.id();
            for sql in [
                "SELECT ';' /* ; hidden in comment */",
                "SELECT id INTO archived_orders FROM orders",
                "SELECT ';'; /* commentary */ SELECT 2",
                "SELECT 'unclosed; SELECT 2",
                "SELECT 1 /* never closed ; SELECT 2",
                "SELECT [a;b] FROM orders PRINT 'notice'",
                "SELECT id FROM orders FOR UPDATE",
                r"SELECT 'a\'; SELECT 2; -- '",
                "SELECT 1 # 2; SELECT 3",
                "SELECT $$; SELECT 2$$",
                "SELECT $test$; SELECT 2$test$; SELECT 3",
                "SELECT $$unclosed; SELECT 2",
                r#"SELECT "a\"; SELECT 2; -- ""#,
                "SELECT 1--1; SELECT 2",
                "SELECT 1 /* outer /* inner */ ; SELECT 2",
                r"SELECT 'a\'; SELECT 2; SELECT '",
                "SELECT 1 /*!80000 ; SELECT 2 */",
                "SELECT 1 /*M!100000 ; SELECT 2 */",
                "SELECT `a;b` FROM orders; SELECT 2",
                "EXPLAIN QUERY PLAN PRAGMA query_only",
            ] {
                let scoped = reads_only_for_grammar(sql, owner);
                assert_eq!(scoped, expected.next().unwrap(), "{engine:?}: {sql:?}");
                assert_eq!(scoped, read_only_statement_for_grammar(sql, owner).is_ok(), "{engine:?}: {sql:?}");
            }
        }
        assert!(expected.next().is_none());
    }
}
