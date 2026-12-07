//! Rule S6 failing-first corpus: per-statement state reset at `;` / `GO` and T-SQL implicit boundaries.

use super::{all_engines, assert_sql_clean, grammar_of};
use crate::redact::redact_sql_for_grammar;

#[test]
fn s6_resets_state_at_semicolon_across_all_engines() {
    for engine in all_engines() {
        assert_sql_clean(
            &engine,
            "SELECT (1; SET app.token = SECRET_CANARY; COPY t FROM STDIN\nSECRET_ROW",
            &["SECRET_CANARY", "SECRET_ROW", "app.token"],
        );
        assert_sql_clean(&engine, "SELECT CONVERT(int; SELECT char(83)", &["83"]);
    }

    assert_eq!(
        assert_sql_clean(
            &crate::engine_ids::CLICKHOUSE,
            "SELECT (1; INSERT INTO t FORMAT TabSeparated\nSECRET_ROW",
            &["SECRET_ROW", "TabSeparated"],
        ),
        "SELECT (?; INSERT INTO t …"
    );
}

#[test]
fn s6_tsql_cut_statements_never_break_out_and_implicit_boundaries_respect_exceptions() {
    let mssql = crate::engine_ids::MSSQL;
    let grammar = grammar_of(&mssql);

    // Cut statements must NEVER resume template emission until `;` or `GO`.
    assert_eq!(
        assert_sql_clean(&mssql, "GRANT SELECT ON secret_db.dbo.t TO alice_admin", &["secret_db", "alice_admin"]),
        "GRANT …"
    );
    assert_eq!(
        assert_sql_clean(
            &mssql,
            "CREATE LOGIN alice_admin WITH DEFAULT_DATABASE = prod_billing_db",
            &["alice_admin", "prod_billing_db"]
        ),
        "CREATE LOGIN …"
    );
    assert_eq!(
        assert_sql_clean(
            &mssql,
            "BACKUP DATABASE prod_db TO DISK = 'x' WITH CREDENTIAL = prod_cred",
            &["prod_db", "prod_cred"]
        ),
        "BACKUP …"
    );
    assert_eq!(
        assert_sql_clean(&mssql, "BULK INSERT dbo.t FROM 'x' WITH (DATA_SOURCE = prod_blob)", &["prod_blob"]),
        "BULK …"
    );
    assert_eq!(
        assert_sql_clean(
            &mssql,
            "CREATE PROCEDURE dbo.p AS SELECT secret_col FROM secret_db.dbo.t",
            &["secret_col", "secret_db"]
        ),
        "CREATE PROCEDURE …"
    );

    // Implicit boundaries inside active template statements.
    assert_eq!(
        assert_sql_clean(&mssql, "UPDATE t SET a = 1 SET CONTEXT_INFO 0x1234", &["CONTEXT_INFO", "1234"]),
        "UPDATE t SET a = ? SET …"
    );
    assert_eq!(
        assert_sql_clean(
            &mssql,
            "MERGE t USING s ON t.id = s.id WHEN MATCHED THEN DELETE SET IDENTITY_INSERT prod_db.dbo.t ON",
            &["IDENTITY_INSERT", "prod_db"],
        ),
        "MERGE t USING s ON t.id = s.id WHEN MATCHED THEN DELETE SET …"
    );
    assert_sql_clean(&mssql, "SELECT 1 ELSE secret_bare_token", &["secret_bare_token"]);

    // Standalone GO drops statement state; subsequent unrecognized bare proc call is withheld.
    assert_sql_clean(&mssql, "SELECT * FROM t\nGO\nsecret_db.dbo.sp_secret arg1", &["secret_db", "sp_secret", "arg1"]);

    // Explicit `;` resets cut state so a following template statement works.
    assert_eq!(
        redact_sql_for_grammar("SELECT 1; SET NOCOUNT ON; SELECT a FROM t WHERE x = 'secret'", grammar),
        "SELECT ?; SET …; SELECT a FROM t WHERE x = '?'"
    );

    // Closed exceptions must NOT false-cut template clauses or `.col` references.
    assert_eq!(
        redact_sql_for_grammar("SELECT CASE WHEN x = 1 THEN 2 ELSE 3 END FROM t", grammar),
        "SELECT CASE WHEN x = ? THEN ? ELSE ? END FROM t"
    );
    assert_eq!(redact_sql_for_grammar("ALTER TABLE t DROP COLUMN c", grammar), "ALTER TABLE t DROP COLUMN c");
    assert_eq!(redact_sql_for_grammar("DROP TABLE IF EXISTS dbo.t", grammar), "DROP TABLE IF EXISTS dbo.t");
    assert_eq!(redact_sql_for_grammar("SELECT t.exec, t.end FROM t", grammar), "SELECT t.exec, t.end FROM t");
    assert_eq!(
        redact_sql_for_grammar("SELECT id FROM t ORDER BY id OFFSET 10 ROWS FETCH NEXT 5 ROWS ONLY", grammar),
        "SELECT id FROM t ORDER BY id OFFSET ? ROWS FETCH NEXT ? ROWS ONLY"
    );
    assert_eq!(redact_sql_for_grammar("SELECT * FROM t WITH (NOLOCK)", grammar), "SELECT * FROM t WITH (NOLOCK)");
}
