use super::*;
use crate::Engine;

#[test]
fn each_sql_grammar_classifies_only_its_own_current_maintenance_operations() {
    let roster = crate::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let cases = match engine {
            Engine::Clickhouse => vec![],
            Engine::Mssql => vec![
                ("ALTER INDEX [ix] ON [dbo].[orders] REBUILD WITH (ONLINE = ON)", MaintenanceKind::IndexRebuild),
                ("ALTER INDEX ALL ON dbo.orders REORGANIZE", MaintenanceKind::IndexReorganize),
                ("UPDATE STATISTICS dbo.orders ix", MaintenanceKind::Statistics),
            ],
            Engine::Postgres | Engine::Yugabyte => vec![
                ("CLUSTER orders USING ix", MaintenanceKind::Cluster),
                ("REINDEX (VERBOSE) INDEX CONCURRENTLY public.ix", MaintenanceKind::IndexReindex),
                ("VACUUM (ANALYZE) public.orders", MaintenanceKind::Vacuum),
                ("ANALYZE public.orders", MaintenanceKind::Statistics),
            ],
            Engine::Mysql => vec![
                ("ALTER TABLE orders ADD INDEX ix(id)", MaintenanceKind::IndexCreate),
                ("CREATE OR REPLACE INDEX ix ON orders(id)", MaintenanceKind::IndexReplace),
                ("OPTIMIZE LOCAL TABLE orders", MaintenanceKind::TableOptimize),
                ("REPAIR NO_WRITE_TO_BINLOG TABLE orders QUICK", MaintenanceKind::TableRepair),
                ("ANALYZE TABLE orders", MaintenanceKind::Statistics),
            ],
            Engine::Sqlite => vec![
                ("REINDEX main.ix", MaintenanceKind::IndexReindex),
                ("VACUUM", MaintenanceKind::Vacuum),
                ("ANALYZE main.orders", MaintenanceKind::Statistics),
            ],
        };
        for (sql, kind) in cases {
            assert_eq!(
                crate::sql::maintenance_statement_for_grammar(sql, fixture_owner.grammar()).unwrap(),
                Some(kind),
                "{engine:?}: {sql}"
            );
        }
        assert_eq!(
            crate::sql::maintenance_statement_for_grammar(
                "CREATE UNIQUE INDEX ix ON orders (id)",
                fixture_owner.grammar()
            )
            .unwrap(),
            (engine != Engine::Clickhouse).then_some(MaintenanceKind::IndexCreate)
        );
    }
}

#[test]
fn create_index_if_not_exists_follows_each_engine_grammar() {
    for (engine, allowed) in [
        (Engine::Mssql, false),
        (Engine::Mysql, true),
        (Engine::Postgres, true),
        (Engine::Sqlite, true),
        (Engine::Yugabyte, true),
    ] {
        assert_create_index_variant(engine, "CREATE INDEX IF NOT EXISTS ix ON orders (id)", allowed);
    }
}

#[test]
fn create_index_on_only_follows_each_engine_grammar() {
    for (engine, allowed) in [
        (Engine::Mssql, false),
        (Engine::Mysql, false),
        (Engine::Postgres, true),
        (Engine::Sqlite, false),
        (Engine::Yugabyte, true),
    ] {
        assert_create_index_variant(engine, "CREATE INDEX ix ON ONLY orders (id)", allowed);
    }
}

fn assert_create_index_variant(engine: Engine, sql: &str, allowed: bool) {
    let roster = crate::builtin_roster();
    let result =
        crate::sql::maintenance_statement_for_grammar(sql, crate::test_support::engine(&roster, &engine).grammar());
    if allowed {
        assert_eq!(result.map_err(|error| error.code), Ok(Some(MaintenanceKind::IndexCreate)), "{engine}: {sql}");
    } else {
        assert_eq!(result.map_err(|error| error.code), Err(crate::ErrorCode::InvalidInput), "{engine}: {sql}");
    }
}

#[test]
fn keywords_in_literals_names_comments_modules_and_unrelated_alterations_are_not_maintenance() {
    let roster = crate::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        for sql in [
            "SELECT 'ALTER INDEX ix ON orders REBUILD'",
            "SELECT rebuild FROM orders",
            "/* VACUUM */ SELECT id FROM orders",
        ] {
            assert_eq!(
                crate::sql::maintenance_statement_for_grammar(sql, fixture_owner.grammar()).unwrap(),
                None,
                "{engine:?}: {sql}"
            );
        }
    }
    for sql in [
        "ALTER INDEX ix ON dbo.orders DISABLE",
        "ALTER INDEX ix ON dbo.orders SET (ALLOW_PAGE_LOCKS = OFF)",
        "EXEC dbo.rebuild_indexes",
        "CREATE PROCEDURE dbo.job AS ALTER INDEX ix ON dbo.orders REBUILD",
    ] {
        assert_eq!(
            crate::sql::maintenance_statement_for_grammar(
                sql,
                crate::test_support::engine(&roster, &Engine::Mssql).grammar()
            )
            .unwrap(),
            None,
            "{sql}"
        );
    }
}

#[test]
fn malformed_or_multiple_statements_cannot_supply_current_operation_classification() {
    let roster = crate::builtin_roster();
    for (engine, sql) in [
        (Engine::Mssql, "ALTER INDEX ix ON dbo.orders REBUILD; SELECT 1"),
        (Engine::Mssql, "ALTER INDEX ix ON dbo.orders REBUILD WAITFOR DELAY '00:00:01'"),
        (Engine::Mssql, "ALTER INDEX ix ON dbo.orders REBUILD ("),
        (Engine::Mssql, "CREATE INDEX"),
        (Engine::Postgres, "REINDEX"),
        (Engine::Mysql, "OPTIMIZE TABLE"),
        (Engine::Mysql, "/*! OPTIMIZE TABLE orders */"),
    ] {
        assert!(
            crate::sql::maintenance_statement_for_grammar(sql, crate::test_support::engine(&roster, &engine).grammar())
                .is_err(),
            "{engine:?}: {sql}"
        );
    }
}

#[test]
fn shared_grammar_does_not_make_native_syntax_options_universal() {
    let roster = crate::builtin_roster();
    let postgres_grammar = crate::test_support::engine(&roster, &Engine::Postgres).grammar();
    assert_eq!(
        crate::sql::maintenance_statement_for_grammar(
            "CREATE INDEX CONCURRENTLY ON public.orders (id)",
            postgres_grammar
        )
        .unwrap(),
        Some(MaintenanceKind::IndexCreate)
    );
    assert!(
        crate::sql::maintenance_statement_for_grammar(
            "CREATE INDEX CONCURRENTLY ix ON orders (id)",
            crate::test_support::engine(&roster, &Engine::Mssql).grammar()
        )
        .is_err()
    );
    assert!(
        crate::sql::maintenance_statement_for_grammar("CREATE NONCLUSTERED INDEX ix ON orders (id)", postgres_grammar)
            .is_err()
    );
    assert_eq!(crate::sql::maintenance_statement_for_grammar("OPTIMIZE TABLE orders", postgres_grammar).unwrap(), None);
    assert_eq!(
        crate::sql::maintenance_statement_for_grammar(
            "ALTER INDEX ix ON orders REBUILD",
            crate::test_support::engine(&roster, &Engine::Mysql).grammar()
        )
        .unwrap(),
        None
    );
}

#[test]
fn index_additions_and_replacement_are_leading_grammar_not_keywords_in_unrelated_alterations() {
    let roster = crate::builtin_roster();
    let mysql_grammar = crate::test_support::engine(&roster, &Engine::Mysql).grammar();
    let postgres_grammar = crate::test_support::engine(&roster, &Engine::Postgres).grammar();
    for sql in [
        "ALTER TABLE orders ADD INDEX ix(id)",
        "ALTER TABLE orders ADD KEY (id)",
        "ALTER TABLE orders ADD UNIQUE INDEX ix USING BTREE (id)",
        "ALTER TABLE orders ADD INDEX IF NOT EXISTS ix (id)",
    ] {
        assert_eq!(
            crate::sql::maintenance_statement_for_grammar(sql, mysql_grammar).unwrap(),
            Some(MaintenanceKind::IndexCreate),
            "{sql}"
        );
    }
    for sql in [
        "ALTER TABLE orders ADD COLUMN rebuild INT",
        "ALTER TABLE orders RENAME COLUMN optimize TO rebuild",
        "SELECT 'CREATE OR REPLACE INDEX ix ON orders(id)'",
    ] {
        assert_eq!(crate::sql::maintenance_statement_for_grammar(sql, mysql_grammar).unwrap(), None, "{sql}");
    }
    assert_eq!(
        crate::sql::maintenance_statement_for_grammar(
            "CREATE OR REPLACE UNIQUE INDEX ix USING BTREE ON orders (id)",
            mysql_grammar
        )
        .unwrap(),
        Some(MaintenanceKind::IndexReplace)
    );
    assert!(crate::sql::maintenance_statement_for_grammar("ALTER TABLE orders ADD INDEX ix", mysql_grammar).is_err());
    assert!(
        crate::sql::maintenance_statement_for_grammar("ALTER TABLE orders ADD INDEX ix id", mysql_grammar).is_err()
    );
    for sql in ["CLUSTER", "CLUSTER (VERBOSE) orders USING ix", "CLUSTER VERBOSE orders"] {
        assert_eq!(
            crate::sql::maintenance_statement_for_grammar(sql, postgres_grammar).unwrap(),
            Some(MaintenanceKind::Cluster),
            "{sql}"
        );
    }
    assert_eq!(
        crate::sql::maintenance_statement_for_grammar(
            "CLUSTER orders USING ix",
            crate::test_support::engine(&roster, &Engine::Mssql).grammar()
        )
        .unwrap(),
        None
    );
    assert_eq!(
        crate::sql::maintenance_statement_for_grammar("ALTER TABLE orders ADD INDEX ix(id)", postgres_grammar).unwrap(),
        None
    );
}
