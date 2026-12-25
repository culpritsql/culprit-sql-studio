//! Rule S5 failing-first corpus: template vs cut statement classes, closed DDL modifiers, EXPLAIN forms, MSSQL header.

use super::{all_engines, assert_sql_clean, grammar_of};
use culprit_model::sql::redact_sql_for_grammar;

#[test]
fn s5_template_statements_parameter_header_and_explain_forms() {
    for engine in all_engines() {
        let grammar = grammar_of(&engine);
        assert_eq!(
            redact_sql_for_grammar("SELECT id FROM orders WHERE status = 'open'", grammar),
            "SELECT id FROM orders WHERE status = '?'",
            "{engine:?}"
        );
        assert_eq!(
            redact_sql_for_grammar("WITH c AS (SELECT 1) UPDATE t SET a = 2", grammar),
            "WITH c AS (SELECT ?) UPDATE t SET a = ?",
            "{engine:?}"
        );
        assert_eq!(
            redact_sql_for_grammar("DELETE FROM t WHERE id = 1", grammar),
            "DELETE FROM t WHERE id = ?",
            "{engine:?}"
        );
        assert_eq!(
            redact_sql_for_grammar("INSERT INTO t (a) VALUES (1)", grammar),
            "INSERT INTO t (a) VALUES (?)",
            "{engine:?}"
        );
        assert_eq!(
            redact_sql_for_grammar("(SELECT id FROM a WHERE x = 1) UNION (SELECT id FROM b WHERE y = 2)", grammar),
            "(SELECT id FROM a WHERE x = ?) UNION (SELECT id FROM b WHERE y = ?)",
            "{engine:?}"
        );
        assert_eq!(
            redact_sql_for_grammar("ALTER TABLE orders ADD COLUMN c int", grammar),
            "ALTER TABLE orders ADD COLUMN c int",
            "{engine:?}"
        );
        assert_eq!(
            redact_sql_for_grammar("DROP MATERIALIZED VIEW v", grammar),
            "DROP MATERIALIZED VIEW v",
            "{engine:?}"
        );
    }

    // SQL Server leading parameter header before template statement (type sizes are part of the schema).
    assert_eq!(
        redact_sql_for_grammar(
            "(@P1 int, @P2 nvarchar(4000))SELECT id FROM dbo.orders WHERE id = @P1",
            grammar_of(&culprit_portable_roster::engine_ids::MSSQL),
        ),
        "(@P1 int, @P2 nvarchar(4000))SELECT id FROM dbo.orders WHERE id = @P1"
    );
    assert_eq!(
        redact_sql_for_grammar(
            "CREATE UNIQUE NONCLUSTERED INDEX [ix] ON [dbo].[orders] ([id])",
            grammar_of(&culprit_portable_roster::engine_ids::MSSQL),
        ),
        "CREATE UNIQUE NONCLUSTERED INDEX [ix] ON [dbo].[orders] ([id])"
    );

    // Closed EXPLAIN option forms per grammar.
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        assert_eq!(
            redact_sql_for_grammar("EXPLAIN (ANALYZE, BUFFERS) SELECT id FROM orders WHERE x = 1", grammar_of(&engine)),
            "EXPLAIN (ANALYZE, BUFFERS) SELECT id FROM orders WHERE x = ?",
            "{engine:?}"
        );
        assert_eq!(
            redact_sql_for_grammar("CREATE INDEX CONCURRENTLY ix ON orders (id)", grammar_of(&engine)),
            "CREATE INDEX CONCURRENTLY ix ON orders (id)",
            "{engine:?}"
        );
        assert_eq!(assert_sql_clean(&engine, "EXPLAIN COPY t FROM STDIN", &["COPY", "STDIN"]), "EXPLAIN …");
    }
    assert_eq!(
        redact_sql_for_grammar("EXPLAIN QUERY PLAN SELECT 1", grammar_of(&culprit_portable_roster::engine_ids::SQLITE)),
        "EXPLAIN QUERY PLAN SELECT ?"
    );
    assert_eq!(
        redact_sql_for_grammar("EXPLAIN FORMAT=JSON SELECT 1", grammar_of(&culprit_portable_roster::engine_ids::MYSQL)),
        "EXPLAIN FORMAT=JSON SELECT ?"
    );
    assert_eq!(
        assert_sql_clean(
            &culprit_portable_roster::engine_ids::MYSQL,
            "EXPLAIN secret_db.orders",
            &["secret_db", "orders"]
        ),
        "EXPLAIN …"
    );
}

#[test]
fn s5_cut_class_and_unrecognized_leads_never_echo_secrets() {
    for engine in all_engines() {
        for (sql, canary) in [
            ("SET @u := SECRET_CANARY", "SECRET_CANARY"),
            ("SET NAMES SECRET_CHARSET", "SECRET_CHARSET"),
            ("SET ROLE secret_role", "secret_role"),
            ("SET SESSION AUTHORIZATION secret_user", "secret_user"),
            ("ALTER SYSTEM SET app.k = SECRET_CANARY", "SECRET_CANARY"),
            ("ALTER DATABASE secret_db SET app.k = SECRET_CANARY", "SECRET_CANARY"),
            ("ALTER ROLE alice SET app.k = SECRET_CANARY", "SECRET_CANARY"),
            ("PRAGMA main.key = SECRET_CANARY", "SECRET_CANARY"),
            ("COPY t FROM STDIN\nSECRET_ROW\n\\.", "SECRET_ROW"),
            ("COPY t FROM PROGRAM 'cat /etc/passwd'", "passwd"),
            ("CALL p('secret')", "secret"),
            ("EXEC dbo.p 'secret'", "secret"),
            ("USE prod_db", "prod_db"),
            ("GRANT SELECT ON t TO alice_admin", "alice_admin"),
            ("CREATE USER table_admin IDENTIFIED BY 'pw'", "table_admin"),
            ("CREATE PUBLICATION p FOR TABLE t", "PUBLICATION"),
            ("ATTACH '/var/db' AS vault", "vault"),
            ("CREATE EVENT e ON SCHEDULE EVERY 1 DAY DO CALL log_secret(NOT char(83))", "log_secret"),
        ] {
            assert_sql_clean(&engine, sql, &[canary]);
        }

        // Unrecognized first tokens are NEVER echoed: bare `…`. In T-SQL this one calls a procedure, whose name is shown.
        let is_call = engine == culprit_portable_roster::engine_ids::MSSQL;
        assert_eq!(
            assert_sql_clean(&engine, "secret_db.dbo.login_user alice_admin, tok_999", &["alice_admin", "tok_999"]),
            if is_call { "secret_db.dbo.login_user ?, ?" } else { "…" },
            "{engine:?}"
        );
        assert_eq!(assert_sql_clean(&engine, "alice_password_123", &["alice_password_123"]), "…", "{engine:?}");
        assert_eq!(assert_sql_clean(&engine, "prod-host.internal:5432", &["prod-host", "5432"]), "…", "{engine:?}");
    }

    // Disallowed DDL modifiers force cut class (`CREATE …`).
    assert_eq!(
        assert_sql_clean(
            &culprit_portable_roster::engine_ids::MYSQL,
            "CREATE DEFINER = alice@prod-host VIEW v AS SELECT 1",
            &["alice", "prod-host"],
        ),
        "CREATE DEFINER = … VIEW v AS SELECT ?"
    );
    assert_eq!(
        assert_sql_clean(
            &culprit_portable_roster::engine_ids::CLICKHOUSE,
            "CREATE VIEW v DEFINER = alice_admin AS SELECT 1",
            &["alice_admin", "DEFINER"],
        ),
        "CREATE VIEW v …"
    );
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        assert_eq!(
            assert_sql_clean(&engine, "CREATE FOREIGN TABLE ft (a int) SERVER prod_host", &["prod_host", "FOREIGN"]),
            "CREATE …"
        );
    }
    assert_eq!(
        assert_sql_clean(
            &culprit_portable_roster::engine_ids::MSSQL,
            "CREATE EXTERNAL TABLE et (a int) WITH (DATA_SOURCE = prod_dl)",
            &["prod_dl", "EXTERNAL"],
        ),
        "CREATE …"
    );
    assert_eq!(
        assert_sql_clean(
            &culprit_portable_roster::engine_ids::SQLITE,
            "CREATE VIRTUAL TABLE vt USING csv(filename=/etc/passwd)",
            &["passwd", "VIRTUAL"],
        ),
        "CREATE …"
    );
}
