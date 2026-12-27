//! Rule S6 failing-first corpus: per-statement state reset at `;` / `GO` and T-SQL implicit boundaries.

use super::{all_engines, assert_sql_clean, grammar_of};
use culprit_model::sql::redact_sql_for_grammar;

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
            &culprit_portable_roster::engine_ids::CLICKHOUSE,
            "SELECT (1; INSERT INTO t FORMAT TabSeparated\nSECRET_ROW",
            &["SECRET_ROW", "TabSeparated"],
        ),
        "SELECT (?; INSERT INTO t …"
    );
}

#[test]
fn a_statement_that_loses_nothing_gets_no_marker() {
    for engine in all_engines() {
        for (sql, shared) in [
            ("COMMIT", "COMMIT"),
            ("commit ;", "COMMIT;"),
            ("COMMIT; SELECT 1", "COMMIT; SELECT ?"),
            ("COMMIT 'SECRET'", "COMMIT …"),
            ("COMMIT -- SECRET", "COMMIT …"),
            ("ROLLBACK; COMMIT SECRET;", "ROLLBACK; COMMIT …;"),
        ] {
            assert_eq!(assert_sql_clean(&engine, sql, &["SECRET"]), shared, "{engine:?}");
        }
    }
}

#[test]
fn s6_tsql_cut_statements_never_break_out_and_implicit_boundaries_respect_exceptions() {
    let mssql = culprit_portable_roster::engine_ids::MSSQL;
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
            &["prod_billing_db"]
        ),
        "CREATE LOGIN alice_admin …"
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
        "CREATE PROCEDURE dbo.p …"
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

    // Standalone GO drops statement state; the first statement after it can call a procedure without EXEC.
    assert_eq!(
        assert_sql_clean(&mssql, "SELECT * FROM t\nGO\nshop.dbo.close_day SECRET_ARG", &["SECRET_ARG"]),
        "SELECT * FROM t\nGO\nshop.dbo.close_day ?"
    );
    assert_eq!(
        assert_sql_clean(&mssql, "SELECT * FROM t; secret_db.dbo.sp_secret arg1", &["secret_db", "sp_secret", "arg1"]),
        "SELECT * FROM t; …"
    );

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

    // R42a-C3: ALTER TABLE structured exceptions must NEVER let following DDL statements bypass S6. The name of a login,
    // user, database or credential is shown, and what follows it isn't.
    for (sql, shown) in [
        ("DROP USER ada", "DROP USER ada"),
        ("DROP LOGIN ada", "DROP LOGIN ada"),
        ("DROP DATABASE billing", "DROP DATABASE billing"),
        ("DROP CREDENTIAL store", "DROP CREDENTIAL store"),
        ("CREATE USER ada WITH DEFAULT_SCHEMA = secret_schema", "CREATE USER ada …"),
        ("ALTER LOGIN ada WITH PASSWORD = 0xCAFE HASHED", "ALTER LOGIN ada …"),
    ] {
        let sql = format!("ALTER TABLE dbo.orders ADD col1 INT {sql}");
        let shown = format!("ALTER TABLE dbo.orders ADD col1 INT {shown}");
        assert_eq!(assert_sql_clean(&mssql, &sql, &["secret_schema", "CAFE"]), shown);
    }
    for (sql, forbidden) in [
        (
            "ALTER TABLE dbo.orders ADD col1 INT ADD SIGNATURE TO OBJECT::dbo.p BY CERTIFICATE secret_cert",
            "secret_cert",
        ),
        ("ALTER TABLE dbo.orders ADD col1 INT ENABLE TRIGGER secret_tr ON DATABASE", "secret_tr"),
    ] {
        assert_sql_clean(&mssql, sql, &[forbidden]);
    }
    // Valid single ALTER TABLE actions still survive.
    assert_eq!(
        redact_sql_for_grammar("ALTER TABLE dbo.orders ADD col1 INT", grammar),
        "ALTER TABLE dbo.orders ADD col1 INT"
    );
    assert_eq!(
        redact_sql_for_grammar("ALTER TABLE dbo.orders DROP CONSTRAINT fk_orders", grammar),
        "ALTER TABLE dbo.orders DROP CONSTRAINT fk_orders"
    );
    assert_eq!(
        redact_sql_for_grammar("ALTER TABLE dbo.orders ALTER COLUMN col1 BIGINT", grammar),
        "ALTER TABLE dbo.orders ALTER COLUMN col1 BIGINT"
    );
    assert_eq!(
        redact_sql_for_grammar("ALTER TABLE dbo.orders ENABLE TRIGGER tr_orders", grammar),
        "ALTER TABLE dbo.orders ENABLE TRIGGER tr_orders"
    );
    assert_eq!(
        redact_sql_for_grammar(
            "ALTER TABLE dbo.orders WITH CHECK ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES b(id) ON DELETE CASCADE",
            grammar
        ),
        "ALTER TABLE dbo.orders WITH CHECK ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES b(id) ON DELETE CASCADE"
    );

    // R42a-M3: T-SQL GOTO labels with whitespace or comments before `:` must still be withheld.
    for label_sql in [
        "SELECT 1\nsecret_label: SELECT 2",
        "SELECT 1\nsecret_label : SELECT 2",
        "SELECT 1\nsecret_label /* comment */ : SELECT 2",
    ] {
        assert_sql_clean(&mssql, label_sql, &["secret_label", "comment"]);
    }
}
