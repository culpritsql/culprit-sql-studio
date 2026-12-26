use crate as culprit_portable_roster;
use culprit_model::EngineId;
use culprit_model::MaintenanceKind;

#[test]
fn each_sql_grammar_classifies_only_its_own_current_maintenance_operations() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        let cases = match engine {
            ref owner if *owner == culprit_portable_roster::engine_ids::CLICKHOUSE => vec![
                ("OPTIMIZE TABLE shop.orders FINAL", MaintenanceKind::TableOptimize),
                ("BACKUP TABLE shop.orders TO Disk('backups', 'orders.zip')", MaintenanceKind::Backup),
                ("CHECK TABLE shop.orders", MaintenanceKind::IntegrityCheck),
            ],
            ref owner if *owner == culprit_portable_roster::engine_ids::MSSQL => vec![
                ("ALTER INDEX [ix] ON [dbo].[orders] REBUILD WITH (ONLINE = ON)", MaintenanceKind::IndexRebuild),
                ("ALTER INDEX ALL ON dbo.orders REORGANIZE", MaintenanceKind::IndexReorganize),
                ("UPDATE STATISTICS dbo.orders ix", MaintenanceKind::Statistics),
                ("BACKUP DATABASE [shop] TO DISK = N'shop.bak' WITH COMPRESSION", MaintenanceKind::Backup),
                ("BACKUP LOG shop TO URL = 'https://backups.example/shop.trn'", MaintenanceKind::Backup),
                ("DBCC CHECKDB (N'shop') WITH NO_INFOMSGS", MaintenanceKind::IntegrityCheck),
            ],
            ref owner
                if *owner == culprit_portable_roster::engine_ids::POSTGRES
                    || *owner == culprit_portable_roster::engine_ids::YUGABYTE =>
            {
                vec![
                    ("CLUSTER orders USING ix", MaintenanceKind::Cluster),
                    ("REINDEX (VERBOSE) INDEX CONCURRENTLY public.ix", MaintenanceKind::IndexReindex),
                    ("VACUUM (ANALYZE) public.orders", MaintenanceKind::Vacuum),
                    ("ANALYZE public.orders", MaintenanceKind::Statistics),
                ]
            }
            ref owner if *owner == culprit_portable_roster::engine_ids::MYSQL => vec![
                ("ALTER TABLE orders ADD INDEX ix(id)", MaintenanceKind::IndexCreate),
                ("CREATE OR REPLACE INDEX ix ON orders(id)", MaintenanceKind::IndexReplace),
                ("OPTIMIZE LOCAL TABLE orders", MaintenanceKind::TableOptimize),
                ("REPAIR NO_WRITE_TO_BINLOG TABLE orders QUICK", MaintenanceKind::TableRepair),
                ("ANALYZE TABLE orders", MaintenanceKind::Statistics),
                ("CHECK TABLE orders EXTENDED", MaintenanceKind::IntegrityCheck),
            ],
            ref owner if *owner == culprit_portable_roster::engine_ids::SQLITE => vec![
                ("REINDEX main.ix", MaintenanceKind::IndexReindex),
                ("VACUUM", MaintenanceKind::Vacuum),
                ("ANALYZE main.orders", MaintenanceKind::Statistics),
            ],
            _ => unreachable!("fixture owner outside the built-in roster"),
        };
        for (sql, kind) in cases {
            assert_eq!(
                culprit_model::sql::maintenance_statement_for_grammar(sql, fixture_owner.grammar()).unwrap(),
                Some(kind),
                "{engine:?}: {sql}"
            );
        }
        assert_eq!(
            culprit_model::sql::maintenance_statement_for_grammar(
                "CREATE UNIQUE INDEX ix ON orders (id)",
                fixture_owner.grammar()
            )
            .unwrap(),
            (engine != culprit_portable_roster::engine_ids::CLICKHOUSE).then_some(MaintenanceKind::IndexCreate)
        );
    }
}

#[test]
fn create_index_if_not_exists_follows_each_engine_grammar() {
    for (engine, allowed) in [
        (culprit_portable_roster::engine_ids::MSSQL, false),
        (culprit_portable_roster::engine_ids::MYSQL, true),
        (culprit_portable_roster::engine_ids::POSTGRES, true),
        (culprit_portable_roster::engine_ids::SQLITE, true),
        (culprit_portable_roster::engine_ids::YUGABYTE, true),
    ] {
        assert_create_index_variant(engine.clone(), "CREATE INDEX IF NOT EXISTS ix ON orders (id)", allowed);
    }
}

#[test]
fn create_index_on_only_follows_each_engine_grammar() {
    for (engine, allowed) in [
        (culprit_portable_roster::engine_ids::MSSQL, false),
        (culprit_portable_roster::engine_ids::MYSQL, false),
        (culprit_portable_roster::engine_ids::POSTGRES, true),
        (culprit_portable_roster::engine_ids::SQLITE, false),
        (culprit_portable_roster::engine_ids::YUGABYTE, true),
    ] {
        assert_create_index_variant(engine.clone(), "CREATE INDEX ix ON ONLY orders (id)", allowed);
    }
}

fn assert_create_index_variant(engine: EngineId, sql: &str, allowed: bool) {
    let roster = culprit_portable_roster::builtin_roster();
    let result =
        culprit_model::sql::maintenance_statement_for_grammar(sql, super::fixture_engine(&roster, &engine).grammar());
    if allowed {
        assert_eq!(result.map_err(|error| error.code), Ok(Some(MaintenanceKind::IndexCreate)), "{engine}: {sql}");
    } else {
        assert_eq!(
            result.map_err(|error| error.code),
            Err(culprit_model::error::ErrorCode::InvalidInput),
            "{engine}: {sql}"
        );
    }
}

#[test]
fn keywords_in_literals_names_comments_modules_and_unrelated_alterations_are_not_maintenance() {
    let roster = culprit_portable_roster::builtin_roster();
    for fixture_owner in roster.engines() {
        let engine = fixture_owner.id();
        for sql in [
            "SELECT 'ALTER INDEX ix ON orders REBUILD'",
            "SELECT rebuild FROM orders",
            "/* VACUUM */ SELECT id FROM orders",
        ] {
            assert_eq!(
                culprit_model::sql::maintenance_statement_for_grammar(sql, fixture_owner.grammar()).unwrap(),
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
            culprit_model::sql::maintenance_statement_for_grammar(
                sql,
                super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar()
            )
            .unwrap(),
            None,
            "{sql}"
        );
    }
}

#[test]
fn malformed_or_multiple_statements_cannot_supply_current_operation_classification() {
    let roster = culprit_portable_roster::builtin_roster();
    for (engine, sql) in [
        (culprit_portable_roster::engine_ids::MSSQL, "ALTER INDEX ix ON dbo.orders REBUILD; SELECT 1"),
        (culprit_portable_roster::engine_ids::MSSQL, "ALTER INDEX ix ON dbo.orders REBUILD WAITFOR DELAY '00:00:01'"),
        (culprit_portable_roster::engine_ids::MSSQL, "ALTER INDEX ix ON dbo.orders REBUILD ("),
        (culprit_portable_roster::engine_ids::MSSQL, "CREATE INDEX"),
        (culprit_portable_roster::engine_ids::POSTGRES, "REINDEX"),
        (culprit_portable_roster::engine_ids::MYSQL, "OPTIMIZE TABLE"),
        (culprit_portable_roster::engine_ids::MYSQL, "/*! OPTIMIZE TABLE orders */"),
    ] {
        assert!(
            culprit_model::sql::maintenance_statement_for_grammar(
                sql,
                super::fixture_engine(&roster, &engine).grammar()
            )
            .is_err(),
            "{engine:?}: {sql}"
        );
    }
}

#[test]
fn shared_grammar_does_not_make_native_syntax_options_universal() {
    let roster = culprit_portable_roster::builtin_roster();
    let postgres_grammar = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar();
    assert_eq!(
        culprit_model::sql::maintenance_statement_for_grammar(
            "CREATE INDEX CONCURRENTLY ON public.orders (id)",
            postgres_grammar
        )
        .unwrap(),
        Some(MaintenanceKind::IndexCreate)
    );
    assert!(
        culprit_model::sql::maintenance_statement_for_grammar(
            "CREATE INDEX CONCURRENTLY ix ON orders (id)",
            super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar()
        )
        .is_err()
    );
    assert!(
        culprit_model::sql::maintenance_statement_for_grammar(
            "CREATE NONCLUSTERED INDEX ix ON orders (id)",
            postgres_grammar
        )
        .is_err()
    );
    assert_eq!(
        culprit_model::sql::maintenance_statement_for_grammar("OPTIMIZE TABLE orders", postgres_grammar).unwrap(),
        None
    );
    assert_eq!(
        culprit_model::sql::maintenance_statement_for_grammar(
            "ALTER INDEX ix ON orders REBUILD",
            super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar()
        )
        .unwrap(),
        None
    );
}

#[test]
fn index_additions_and_replacement_are_leading_grammar_not_keywords_in_unrelated_alterations() {
    let roster = culprit_portable_roster::builtin_roster();
    let mysql_grammar = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::MYSQL).grammar();
    let postgres_grammar = super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::POSTGRES).grammar();
    for sql in [
        "ALTER TABLE orders ADD INDEX ix(id)",
        "ALTER TABLE orders ADD KEY (id)",
        "ALTER TABLE orders ADD UNIQUE INDEX ix USING BTREE (id)",
        "ALTER TABLE orders ADD INDEX IF NOT EXISTS ix (id)",
    ] {
        assert_eq!(
            culprit_model::sql::maintenance_statement_for_grammar(sql, mysql_grammar).unwrap(),
            Some(MaintenanceKind::IndexCreate),
            "{sql}"
        );
    }
    for sql in [
        "ALTER TABLE orders ADD COLUMN rebuild INT",
        "ALTER TABLE orders RENAME COLUMN optimize TO rebuild",
        "SELECT 'CREATE OR REPLACE INDEX ix ON orders(id)'",
    ] {
        assert_eq!(culprit_model::sql::maintenance_statement_for_grammar(sql, mysql_grammar).unwrap(), None, "{sql}");
    }
    assert_eq!(
        culprit_model::sql::maintenance_statement_for_grammar(
            "CREATE OR REPLACE UNIQUE INDEX ix USING BTREE ON orders (id)",
            mysql_grammar
        )
        .unwrap(),
        Some(MaintenanceKind::IndexReplace)
    );
    assert!(
        culprit_model::sql::maintenance_statement_for_grammar("ALTER TABLE orders ADD INDEX ix", mysql_grammar)
            .is_err()
    );
    assert!(
        culprit_model::sql::maintenance_statement_for_grammar("ALTER TABLE orders ADD INDEX ix id", mysql_grammar)
            .is_err()
    );
    for sql in ["CLUSTER", "CLUSTER (VERBOSE) orders USING ix", "CLUSTER VERBOSE orders"] {
        assert_eq!(
            culprit_model::sql::maintenance_statement_for_grammar(sql, postgres_grammar).unwrap(),
            Some(MaintenanceKind::Cluster),
            "{sql}"
        );
    }
    assert_eq!(
        culprit_model::sql::maintenance_statement_for_grammar(
            "CLUSTER orders USING ix",
            super::fixture_engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar()
        )
        .unwrap(),
        None
    );
    assert_eq!(
        culprit_model::sql::maintenance_statement_for_grammar("ALTER TABLE orders ADD INDEX ix(id)", postgres_grammar)
            .unwrap(),
        None
    );
}
