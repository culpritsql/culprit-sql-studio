use crate as culprit_portable_roster;
use culprit_model::sql::{check_for_grammar, read_only_statement_for_grammar, reads_only_for_grammar};
use culprit_model::{error::Result, sql::StatementCheck};

#[test]
fn scoped_read_admission_signatures_require_the_engine_handle() {
    use culprit_model::ResolvedEngine;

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
            true, false, false, false, false, false, false, false, false, true, false, false, false, true, false, true,
            true, true, false, true,
        ], // PostgreSQL
        [
            true, false, false, false, false, false, false, false, false, true, false, false, false, true, false, true,
            true, true, false, true,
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
            true, false, false, false, false, false, false, true, true, true, false, false, true, true, false, true,
            true, true, false, true,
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
