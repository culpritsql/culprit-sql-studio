use crate::SnapshotDraft as Snapshot;

use super::alter_table::normalized_base_type_with;

fn postgres_snapshot() -> Snapshot {
    serde_json::from_str(include_str!("../../../../../../fixtures/postgres-demo.json")).unwrap()
}

#[test]
fn statement_locations_are_exact_and_locale_independent_in_unicode_scripts() {
    let mut snapshot = postgres_snapshot();
    snapshot.tables[0].rows = Some(500_000.0);
    let table = &snapshot.tables[0].name;
    let statement = format!("CREATE INDEX idx_location ON {table} (created_at);");
    let prefix = format!("-- 😀 {table}\nSELECT 'é';\n");
    let script = format!("{prefix}{statement}\n{statement}");
    let reference = {
        let snapshot: &crate::SnapshotDraft = &snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &script,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(reference.len(), 2);
    for language in culprit_model::i18n::languages() {
        let findings = culprit_model::i18n::scope(&language.code, || {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &script,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        });
        for (index, finding) in findings.iter().enumerate() {
            let source = finding.facts.statement.as_ref().unwrap();
            assert_eq!(source.sql, statement);
            assert_eq!(source.line, index + 3);
            assert_eq!(finding.id, reference[index].id);
            assert_eq!(finding.severity, reference[index].severity);
            assert_eq!(finding.fix.as_ref().unwrap().sql, reference[index].fix.as_ref().unwrap().sql);
            let units: Vec<u16> = script.encode_utf16().skip(source.start).take(source.end - source.start).collect();
            assert_eq!(String::from_utf16(&units).unwrap(), statement);
        }
    }
}

#[test]
fn flags_blocking_create_index_unless_concurrent() {
    let mut s = postgres_snapshot();
    s.tables[0].rows = Some(500_000.0);
    let table = s.tables[0].name.clone();
    let sql = format!("CREATE INDEX idx_test ON {table} (created_at);");
    let out = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(out.len(), 1);
    assert!(out[0].id.starts_with("sql-lint:blocking-index:"));
    assert!(
        crate::test_support::granted_fix(&s, out[0].fix.as_ref().unwrap())
            .unwrap()
            .contains("CREATE INDEX CONCURRENTLY")
    );

    let ok_sql = format!("CREATE INDEX CONCURRENTLY idx_test ON {table} (created_at);");
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &ok_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty()
    );
}

#[test]
fn timescale_hypertables_do_not_require_concurrent_index_ddl() {
    let mut s = postgres_snapshot();
    s.tables[0].rows = Some(500_000.0);
    s.tables[0].kind = Some("hypertable".into());
    let table = s.tables[0].name.clone();
    let schema = s.tables[0].schema.clone();
    let idx_name = s.indexes.iter().find(|i| i.schema == schema && i.table == table).map(|i| i.name.clone()).unwrap();

    let sql = format!(
        "CREATE INDEX idx_hypertable_time ON {table} (created_at);\n\
         DROP INDEX {idx_name};\n\
         REINDEX TABLE {table};"
    );
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty()
    );
}

#[test]
fn flags_unindexed_and_mismatched_foreign_key_additions() {
    let mut s = postgres_snapshot();
    let child = s.tables[0].name.clone();
    let parent = s.tables[1].name.clone();
    let schema = s.tables[0].schema.clone();
    s.columns.push(culprit_model::catalog::ColumnInfo {
        schema: schema.clone(),
        table: child.clone(),
        name: "parent_ref_id".into(),
        data_type: "integer".into(),
        nullable: true,
        default: None,
        generated: false,
        ordinal: 99,
    });
    s.columns.retain(|c| !(c.table == parent && c.name == "id"));
    s.columns.push(culprit_model::catalog::ColumnInfo {
        schema: schema.clone(),
        table: parent.clone(),
        name: "id".into(),
        data_type: "bigint".into(),
        nullable: false,
        default: None,
        generated: false,
        ordinal: 1,
    });
    let sql =
        format!("ALTER TABLE {child} ADD CONSTRAINT fk_parent FOREIGN KEY (parent_ref_id) REFERENCES {parent} (id);");
    let out = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let missing_index = format!("sql-lint:unindexed-fk:{schema}.{child}.parent_ref_id");
    let type_mismatch = format!("sql-lint:fk-type-mismatch:{schema}.{child}.parent_ref_id");
    assert!(out.iter().any(|f| f.id == missing_index.as_str()));
    assert!(out.iter().any(|f| f.id == type_mismatch.as_str()));

    // Including a CREATE INDEX in the same migration clears the unindexed-fk warning.
    let with_index = format!("CREATE INDEX CONCURRENTLY idx_child_parent ON {child} (parent_ref_id);\n{sql}");
    let out2 = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &with_index,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(!out2.iter().any(|f| f.id.starts_with("sql-lint:unindexed-fk:")));
    assert!(out2.iter().any(|f| f.id.starts_with("sql-lint:fk-type-mismatch:")));
}

#[test]
fn flags_table_rewrite_and_set_not_null_on_large_tables() {
    let mut s = postgres_snapshot();
    s.tables[0].rows = Some(1_200_000.0);
    let table = s.tables[0].name.clone();
    let sql = format!(
        "ALTER TABLE {table} ALTER COLUMN payload TYPE text;\nALTER TABLE {table} ALTER COLUMN payload SET NOT NULL;"
    );
    let out = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(out.iter().any(|f| f.id.starts_with("sql-lint:table-rewrite:")));
    assert!(out.iter().any(|f| f.id.starts_with("sql-lint:set-not-null:")));
}

#[test]
fn flags_concurrent_index_in_transaction_and_multi_action_alter_table() {
    let mut s = postgres_snapshot();
    s.tables[0].rows = Some(500_000.0);
    let table = s.tables[0].name.clone();
    let sql = format!(
        "BEGIN;\nCREATE INDEX CONCURRENTLY idx_tx ON {table} (created_at);\nCOMMIT;\n\
         ALTER TABLE {table} ADD COLUMN token uuid DEFAULT gen_random_uuid(), \
         ADD COLUMN created_ts timestamptz DEFAULT now(), \
         ADD CONSTRAINT chk_positive CHECK (amount > 0), \
         ALTER COLUMN status SET NOT NULL;"
    );
    let out = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(out.iter().any(|f| f.id == "sql-lint:concurrent-in-tx:idx_tx"), "{out:#?}");
    assert!(out.iter().any(|f| f.id.ends_with(".token") && f.id.starts_with("sql-lint:volatile-default:")));
    assert!(!out.iter().any(|f| f.id.ends_with(".created_ts")));
    assert!(
        out.iter().any(|f| f.id.starts_with("sql-lint:unvalidated-constraint:") && f.id.ends_with(":chk_positive"))
    );
    assert!(out.iter().any(|f| f.id.starts_with("sql-lint:set-not-null:")));

    // Adding NOT VALID to the CHECK constraint suppresses the unvalidated-constraint warning.
    let valid_sql = format!("ALTER TABLE {table} ADD CONSTRAINT chk_positive CHECK (amount > 0) NOT VALID;");
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &valid_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty()
    );
}

#[test]
fn flags_blocking_drop_index_truncate_and_workload_breaking_ddl() {
    let mut s = postgres_snapshot();
    s.tables[0].rows = Some(500_000.0);
    let table = s.tables[0].name.clone();
    let schema = s.tables[0].schema.clone();
    let idx_name = s.indexes.iter().find(|i| i.schema == schema && i.table == table).map(|i| i.name.clone()).unwrap();
    if let Some(w) = s.workload.as_mut()
        && let Some(q) = w.queries.first_mut()
    {
        q.text = format!("SELECT id, legacy_col FROM {schema}.{table} WHERE id = $1");
        q.plan = None;
        q.last_seen = None;
    }
    let sql = format!(
        "DROP INDEX {idx_name};\n\
         TRUNCATE TABLE {table};\n\
         ALTER TABLE {table} DROP COLUMN legacy_col;"
    );
    let out = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(out.iter().any(|f| f.id.as_str() == format!("sql-lint:blocking-drop-index:{idx_name}")), "{out:#?}");
    assert!(out.iter().any(|f| f.id.as_str() == format!("sql-lint:truncate:{schema}.{table}")));
    assert!(out.iter().any(|f| f.id.as_str() == format!("sql-lint:workload-break:{schema}.{table}.legacy_col")));
}

#[test]
fn flags_not_null_without_default_blocking_unique_and_recognizes_validated_not_null() {
    let mut s = postgres_snapshot();
    s.tables[0].rows = Some(500_000.0);
    let table = s.tables[0].name.clone();
    let schema = s.tables[0].schema.clone();
    let sql = format!(
        "ALTER TABLE {table} ADD COLUMN required_code text NOT NULL;\n\
         ALTER TABLE {table} ADD CONSTRAINT uq_code UNIQUE (required_code);"
    );
    let out = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(
        out.iter()
            .any(|f| f.id.as_str() == format!("sql-lint:not-null-without-default:{schema}.{table}.required_code"))
    );
    assert!(
        out.iter().any(|f| f.id.as_str() == format!("sql-lint:blocking-unique-constraint:{schema}.{table}:uq_code"))
    );

    let safe_sql = format!(
        "ALTER TABLE {table} ADD CONSTRAINT chk_status_nn CHECK (status IS NOT NULL) NOT VALID;\n\
         ALTER TABLE {table} VALIDATE CONSTRAINT chk_status_nn;\n\
         ALTER TABLE {table} ALTER COLUMN status SET NOT NULL;\n\
         CREATE UNIQUE INDEX CONCURRENTLY idx_uq_code ON {table} (required_code);\n\
         ALTER TABLE {table} ADD CONSTRAINT uq_code UNIQUE USING INDEX idx_uq_code;"
    );
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &safe_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty()
    );
}

#[test]
fn skips_metadata_only_type_widenings_and_flags_rewriting_type_changes() {
    let mut s = postgres_snapshot();
    s.tables[0].rows = Some(500_000.0);
    let table = s.tables[0].name.clone();
    let schema = s.tables[0].schema.clone();
    s.columns.push(culprit_model::catalog::ColumnInfo {
        schema: schema.clone(),
        table: table.clone(),
        name: "short_code".into(),
        data_type: "character varying(50)".into(),
        nullable: true,
        default: None,
        generated: false,
        ordinal: 90,
    });
    s.columns.push(culprit_model::catalog::ColumnInfo {
        schema: schema.clone(),
        table: table.clone(),
        name: "amount".into(),
        data_type: "numeric(10,2)".into(),
        nullable: true,
        default: None,
        generated: false,
        ordinal: 91,
    });

    // Metadata-only widenings in PostgreSQL do not rewrite the table.
    let widen_sql = format!(
        "ALTER TABLE {table} ALTER COLUMN short_code TYPE varchar(120);\n\
         ALTER TABLE {table} ALTER COLUMN short_code TYPE text;\n\
         ALTER TABLE {table} ALTER COLUMN amount TYPE numeric(14, 2);\n\
         ALTER TABLE {table} ALTER COLUMN amount TYPE numeric;"
    );
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &widen_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty()
    );

    // Narrowing length, changing scale, or supplying a USING clause rewrites the table.
    let narrow_sql = format!("ALTER TABLE {table} ALTER COLUMN short_code TYPE varchar(20);");
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &narrow_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .iter()
        .any(|f| f.id.starts_with("sql-lint:table-rewrite:"))
    );

    let scale_sql = format!("ALTER TABLE {table} ALTER COLUMN amount TYPE numeric(14, 4);");
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &scale_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .iter()
        .any(|f| f.id.starts_with("sql-lint:table-rewrite:"))
    );

    let using_sql = format!("ALTER TABLE {table} ALTER COLUMN short_code TYPE text USING trim(short_code);");
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &using_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .iter()
        .any(|f| f.id.starts_with("sql-lint:table-rewrite:"))
    );
}

#[test]
fn flags_vacuum_full_cluster_blocking_reindex_and_suppresses_concurrent_quick_fix_in_tx() {
    let mut s = postgres_snapshot();
    s.tables[0].rows = Some(500_000.0);
    let table = s.tables[0].name.clone();
    let schema = s.tables[0].schema.clone();
    let idx_name = s.indexes.iter().find(|i| i.schema == schema && i.table == table).map(|i| i.name.clone()).unwrap();

    let maint_sql = format!(
        "VACUUM FULL {table};\n\
         CLUSTER {table} USING {idx_name};\n\
         REINDEX TABLE {table};\n\
         REINDEX INDEX {idx_name};"
    );
    let out = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &maint_sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(out.iter().any(|f| f.id.as_str() == format!("sql-lint:vacuum-full:{schema}.{table}")), "{out:#?}");
    assert!(out.iter().any(|f| f.id.as_str() == format!("sql-lint:cluster:{schema}.{table}")));
    assert!(out.iter().any(|f| f.id.as_str() == format!("sql-lint:blocking-reindex:{schema}.{table}")));
    assert!(out.iter().any(|f| f.id.as_str() == format!("sql-lint:blocking-reindex:{idx_name}")));

    // Inside BEGIN ... COMMIT, CREATE INDEX omits the CONCURRENTLY quick-fix SQL.
    let tx_sql = format!("BEGIN;\ncreate  unique\n  index idx_new on {table} (id);\nCOMMIT;");
    let tx_out = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &tx_sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(tx_out.len(), 1);
    assert!(tx_out[0].fix.as_ref().unwrap().sql.is_none());

    // Outside a transaction, mixed-case / multiline CREATE UNIQUE INDEX gets a clean CONCURRENTLY quick fix.
    let non_tx_sql = format!("create  unique\n  index idx_new on {table} (id);");
    let non_tx_out = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &non_tx_sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(
        crate::test_support::granted_fix(&s, non_tx_out[0].fix.as_ref().unwrap()).as_deref(),
        Some(format!("create  unique\n  index CONCURRENTLY idx_new on {table} (id);").as_str())
    );

    // MySQL online DDL: CREATE INDEX, DROP INDEX, and ALTER TABLE without LOCK=NONE or ALGORITHM=INSTANT are flagged.
    let mut mysql_s = s.clone();
    mysql_s.server.engine = culprit_portable_roster::engine_ids::MYSQL;
    let mysql_sql = format!(
        "CREATE INDEX idx_mysql_test ON {table} (created_at);\n\
         DROP INDEX {idx_name} ON {table};\n\
         ALTER TABLE {table} ADD COLUMN notes varchar(120);"
    );
    let mysql_out = {
        let snapshot: &crate::SnapshotDraft = &mysql_s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &mysql_sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(
        mysql_out.iter().any(|f| f.id.as_str() == format!("sql-lint:blocking-index:{schema}.{table}")),
        "{mysql_out:#?}"
    );
    assert!(mysql_out.iter().any(|f| f.id.as_str() == format!("sql-lint:blocking-drop-index:{idx_name}")));
    assert!(mysql_out.iter().any(|f| f.id.as_str() == format!("sql-lint:mysql-online-ddl:{schema}.{table}")));

    let mysql_safe = format!(
        "CREATE INDEX idx_mysql_test ON {table} (created_at) ALGORITHM=INPLACE LOCK=NONE;\n\
         DROP INDEX {idx_name} ON {table} ALGORITHM=INPLACE LOCK=NONE;\n\
         ALTER TABLE {table} ADD COLUMN notes varchar(120), ALGORITHM=INSTANT;"
    );
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &mysql_s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &mysql_safe,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty()
    );

    // Auto-fixing rewrites fixable statements in place and resolves their lint findings.
    let raw_migration = format!(
        "-- migration header\n\
         CREATE INDEX /* keep comment */ idx_auto_fix ON {table} (created_at);\n\
         DROP INDEX {idx_name};\n"
    );
    let (rewritten, count) = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::apply_sql_fixes_in(
            snapshot,
            &raw_migration,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(count, 2);
    assert!(rewritten.contains("-- migration header"));
    assert!(rewritten.contains("CREATE INDEX CONCURRENTLY /* keep comment */ idx_auto_fix"));
    assert!(rewritten.contains(&format!("DROP INDEX CONCURRENTLY IF EXISTS {idx_name};")));
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &rewritten,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty(),
        "{:?}",
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &rewritten,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
    );

    // Dollar-quoted PL/pgSQL function bodies containing BEGIN ...; END; do not corrupt transaction state.
    let plpgsql_sql = format!(
        "CREATE OR REPLACE FUNCTION touch_row() RETURNS trigger AS $$\n\
         BEGIN\n\
           NEW.updated_at = now();\n\
           RETURN NEW;\n\
         END;\n\
         $$ LANGUAGE plpgsql;\n\
         CREATE INDEX CONCURRENTLY idx_after_fn ON {table} (created_at);\n"
    );
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &plpgsql_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty()
    );

    // Validating a foreign key constraint does not suppress SET NOT NULL on the same table.
    let fk_val_sql = format!(
        "ALTER TABLE {table} ADD CONSTRAINT fk_ref FOREIGN KEY (id) REFERENCES {table} (id) NOT VALID;\n\
         ALTER TABLE {table} VALIDATE CONSTRAINT fk_ref;\n\
         ALTER TABLE {table} ALTER COLUMN status SET NOT NULL;"
    );
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &fk_val_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .iter()
        .any(|f| f.id.starts_with("sql-lint:set-not-null:"))
    );

    // Multiple separate ALTER TABLE statements on the same table in one script are each linted independently.
    let multi_alter_sql = format!(
        "ALTER TABLE {table} ALTER COLUMN col_a SET NOT NULL;\n\
         ALTER TABLE {table} ALTER COLUMN col_b SET NOT NULL;"
    );
    let multi_alter_out = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &multi_alter_sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(
        multi_alter_out.iter().filter(|f| f.id.as_str() == format!("sql-lint:set-not-null:{schema}.{table}")).count(),
        2
    );

    // MySQL unsigned vs signed integer types on FK columns are caught as a type mismatch.
    assert_eq!(normalized_base_type_with("bigint(20) unsigned", &[]), "bigint unsigned");
    assert_eq!(normalized_base_type_with("bigint(20)", &[]), "bigint");

    // Nested block comments, CRLF line comments, and delimited names with semicolons are preserved.
    let nested_and_cr = format!(
        "-- header comment\r\nCREATE /* outer /* INDEX */ inner */ INDEX \"idx\"\"semi;colon\" ON {table} (created_at);"
    );
    let (rewritten_nested, nested_count) = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::apply_sql_fixes_in(
            snapshot,
            &nested_and_cr,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(nested_count, 1);
    assert!(rewritten_nested.contains("CREATE /* outer /* INDEX */ inner */ INDEX CONCURRENTLY \"idx\"\"semi;colon\""));
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &rewritten_nested,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty()
    );

    // Column named `modify` or `alter`, or nullable column with `CHECK (c IS NOT NULL) NOT VALID`, does not false-flag.
    let col_edge_sql = format!(
        "ALTER TABLE {table} ADD COLUMN modify varchar(50);\n\
         ALTER TABLE {table} ADD COLUMN c text CHECK (c IS NOT NULL) NOT VALID;"
    );
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &col_edge_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty(),
        "{:?}",
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &col_edge_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
    );

    // Quoted table name containing a literal dot (`"audit.events"`) matches its single-part table name and script index.
    let mut dotted_snap = s.clone();
    dotted_snap.tables[0].name = "audit.events".into();
    let dotted_sql = "CREATE INDEX CONCURRENTLY idx_audit_parent ON \"audit.events\" (parent_id);\n\
                      ALTER TABLE \"audit.events\" ADD CONSTRAINT fk_audit FOREIGN KEY (parent_id) REFERENCES \"audit.events\" (id) NOT VALID;";
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &dotted_snap;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                dotted_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty(),
        "{:?}",
        {
            let snapshot: &crate::SnapshotDraft = &dotted_snap;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                dotted_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
    );

    // `CREATE INDEX CONCURRENTLY IF NOT EXISTS` inside a transaction extracts the index name (`idx_orders`), not `EXISTS`.
    let conc_if_not_exists = {
        let snapshot: &crate::SnapshotDraft = &s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &format!("BEGIN;\nCREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders ON {table} (customer_id);\nCOMMIT;"),
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(
        conc_if_not_exists.iter().any(|f| f.id == "sql-lint:concurrent-in-tx:idx_orders"),
        "{conc_if_not_exists:?}"
    );

    // Multi-clause `ALTER TABLE` adding both a `NOT VALID` CHECK and a `NOT VALID` FK still lets `VALIDATE CONSTRAINT`
    // for the CHECK constraint satisfy `SET NOT NULL`.
    let multi_constraint_sql = format!(
        "ALTER TABLE {table} \
         ADD CONSTRAINT chk_orders_total CHECK (total IS NOT NULL) NOT VALID, \
         ADD CONSTRAINT fk_orders_parent FOREIGN KEY (parent_id) REFERENCES {table} (id) NOT VALID;\n\
         CREATE INDEX CONCURRENTLY idx_orders_parent ON {table} (parent_id);\n\
         ALTER TABLE {table} VALIDATE CONSTRAINT chk_orders_total;\n\
         ALTER TABLE {table} ALTER COLUMN total SET NOT NULL;"
    );
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &multi_constraint_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty(),
        "{:?}",
        {
            let snapshot: &crate::SnapshotDraft = &s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &multi_constraint_sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
    );

    // `ALTER TABLE ... RENAME <old_col> TO <new_col>` (without `COLUMN`) detects active workload column references.
    let mut snap_with_query = s.clone();
    let schema = snap_with_query.tables[0].schema.clone();
    if let Some(w) = snap_with_query.workload.as_mut()
        && let Some(q) = w.queries.first_mut()
    {
        q.text = format!("SELECT id, legacy_col FROM {schema}.{table} WHERE id = $1");
        q.plan = None;
        q.last_seen = None;
    }
    let rename_short = {
        let snapshot: &crate::SnapshotDraft = &snap_with_query;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &format!("ALTER TABLE {table} RENAME legacy_col TO buyer_id;"),
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(
        rename_short.iter().any(|f| f.id.as_str() == format!("sql-lint:workload-break:{schema}.{table}.legacy_col")),
        "{rename_short:?}"
    );
}

// Moved to culprit-checks::sql_lint::tests::a_table_size_says_what_the_snapshot_knows.

#[test]
fn lint_and_apply_refuse_scripts_over_the_input_byte_bound() {
    let snapshot = postgres_snapshot();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(owner);
    let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
    let oversized = "SELECT 1;\n".repeat((culprit_check_kit::sql_lint::MAX_LINT_SQL_BYTES / 10) + 2);
    assert!(super::lint_sql_in(&snapshot, &oversized, access, plans).is_err());
    assert!(super::apply_sql_fixes_in(&snapshot, &oversized, access, plans).is_err());
}

#[test]
fn lint_sql_in_surfaces_subject_statement_and_workload_bound_limitations() {
    let mut snapshot = lint_target_snapshot("public", "orders");
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(owner);
    let plans = culprit_model::CheckEngines::Admitted(&roster).plans();

    let huge_col = "a".repeat(600);
    let oversized_subject = format!("ALTER TABLE public.orders ADD COLUMN \"{huge_col}\" INT NOT NULL;");
    assert!(
        super::lint_sql_in(&snapshot, &oversized_subject, access, plans).is_err(),
        "lint_sql_in must not silently drop subject validation limitations"
    );

    let many_statements = "SELECT 1;".repeat(2_049);
    assert!(
        super::lint_sql_in(&snapshot, &many_statements, access, plans).is_err(),
        "lint_sql_in must refuse scripts over the statement cap"
    );

    if let Some(workload) = snapshot.workload.as_mut()
        && let Some(query) = workload.queries.first_mut()
    {
        query.text = format!(
            "SELECT {} FROM public.orders WHERE id = 1",
            "a, ".repeat((culprit_check_kit::sql_lint::MAX_LINT_SQL_BYTES / 3) + 16)
        );
        query.plan = None;
        query.last_seen = None;
        query.executions = query.executions.max(5.0);
    }
    assert!(
        super::lint_sql_in(&snapshot, "ALTER TABLE public.orders DROP COLUMN id;", access, plans).is_err(),
        "oversized workload SQL must report a limitation instead of silently passing as clean"
    );
}

fn lint_target_snapshot(schema: &str, name: &str) -> Snapshot {
    let mut snapshot = postgres_snapshot();
    let mut table = snapshot.tables[0].clone();
    table.schema = schema.into();
    table.name = name.into();
    table.rows = Some(1_000_000.0);
    table.kind = None;
    snapshot.tables = vec![table];
    snapshot.indexes.clear();
    snapshot
}

fn assert_lint_rewrite(snapshot: &Snapshot, sql: &str, expected: Option<&str>) {
    let findings = {
        let snapshot: &crate::SnapshotDraft = snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(!findings.is_empty(), "{sql}");
    let fixes: Vec<_> =
        findings.iter().filter_map(|f| crate::test_support::granted_fix(snapshot, f.fix.as_ref()?)).collect();
    assert_eq!(fixes, expected.into_iter().collect::<Vec<_>>(), "{sql}");
    if expected.is_none() {
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::apply_sql_fixes_in(
                    snapshot,
                    sql,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_model::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            },
            (sql.into(), 0),
            "{sql}"
        );
    }
}

fn index_targets() -> Snapshot {
    let mut snapshot = lint_target_snapshot("west", "orders");
    let template = postgres_snapshot().indexes.remove(0);
    for (schema, name) in [("west", "order"), ("east", "Order"), ("east", "order"), ("public", "order")] {
        if snapshot.tables.iter().all(|table| table.schema != schema) {
            let mut table = snapshot.tables[0].clone();
            table.schema = schema.into();
            snapshot.tables.push(table);
        }
        let mut index = template.clone();
        index.schema = schema.into();
        index.table = "orders".into();
        index.name = name.into();
        snapshot.indexes.push(index);
    }
    snapshot
}

fn index_lint(snapshot: &Snapshot, sql: &str) -> Vec<crate::Finding> {
    let roster = culprit_portable_roster::builtin_roster();
    let access = culprit_model::EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap());
    super::lint_sql_in(snapshot, sql, access, culprit_model::CheckPlans::new(&roster)).unwrap()
}

fn assert_no_index_owner(snapshot: &Snapshot, sql: &str) {
    assert!(index_lint(snapshot, sql).is_empty(), "{sql} borrowed a different object's size");
    let roster = culprit_portable_roster::builtin_roster();
    let access = culprit_model::EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap());
    assert_eq!(
        super::apply_sql_fixes_in(snapshot, sql, access, culprit_model::CheckPlans::new(&roster)).unwrap(),
        (sql.to_owned(), 0),
        "{sql}",
    );
}

#[test]
fn explicit_index_diagnostics_follow_the_named_schema_in_either_catalog_order() {
    let mut snapshot = index_targets();
    for reversed in [false, true] {
        if reversed {
            snapshot.indexes.reverse();
            snapshot.tables.reverse();
        }
        for command in ["DROP INDEX", "REINDEX INDEX"] {
            let sql = format!(r#"{command} east."order";"#);
            let findings = index_lint(&snapshot, &sql);
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].subject.name, "east.orders.order");
            assert!(findings[0].summary.contains("east.orders"));
            assert!(!findings[0].summary.contains("west.orders"));
            let edit = if command == "DROP INDEX" {
                r#"DROP INDEX CONCURRENTLY IF EXISTS east."order";"#
            } else {
                r#"REINDEX INDEX CONCURRENTLY east."order";"#
            };
            assert_lint_rewrite(&snapshot, &sql, Some(edit));
        }
    }
}

#[test]
fn a_missing_qualified_index_or_on_table_cannot_borrow_a_local_warning_or_edit() {
    let mut snapshot = index_targets();
    for command in ["DROP INDEX", "REINDEX INDEX"] {
        assert_no_index_owner(&snapshot, &format!(r#"{command} missing."order";"#));
    }
    snapshot.server.engine = culprit_portable_roster::engine_ids::MYSQL;
    assert_no_index_owner(&snapshot, "DROP INDEX `order` ON missing.orders;");
    assert_no_index_owner(&snapshot, "DROP INDEX `order` ON west.unknown;");
}

#[test]
fn conflicting_qualified_index_or_owner_records_never_authorize_an_edit() {
    let source = index_targets();
    let mut conflicting = source.clone();
    conflicting.indexes.push(source.indexes[2].clone());
    let mut duplicate_owner = source.clone();
    let owner = source.tables.iter().find(|table| table.schema == "east").unwrap();
    duplicate_owner.tables.push(owner.clone());
    for snapshot in [&conflicting, &duplicate_owner] {
        for command in ["DROP INDEX", "REINDEX INDEX"] {
            assert_no_index_owner(snapshot, &format!(r#"{command} east."order";"#));
        }
    }
}

#[test]
fn quoted_dots_in_index_names_cannot_switch_the_cost_to_a_different_owner() {
    let mut snapshot = index_targets();
    snapshot.indexes[0].name = "tail".into();
    snapshot.indexes[1].name = "order.tail".into();
    for command in ["DROP INDEX", "REINDEX INDEX"] {
        let sql = format!(r#"{command} east."order.tail";"#);
        let findings = index_lint(&snapshot, &sql);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].subject.name, "east.orders.order.tail");
    }
}

#[test]
fn postgres_index_edits_require_the_diagnostic_index_and_keep_its_source_spelling() {
    let source = index_targets();
    for (command, rewritten) in
        [("DROP INDEX", "DROP INDEX CONCURRENTLY IF EXISTS"), ("REINDEX INDEX", "REINDEX INDEX CONCURRENTLY")]
    {
        for (first, target, subject) in [
            (0, r#"east."order""#, "east.orders.order"),
            (1, r#"east."Order""#, "east.orders.Order"),
            (2, r#"EAST."order""#, "east.orders.order"),
            (3, r#"public."order""#, "public.orders.order"),
        ] {
            let mut snapshot = source.clone();
            snapshot.indexes.swap(0, first);
            let sql = format!("{command} {target};");
            assert_eq!(
                {
                    let snapshot: &crate::SnapshotDraft = &snapshot;
                    let roster =
                        culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                    let owner = roster.require(&snapshot.server.engine).unwrap();
                    crate::analysis::lint_sql_in(
                        snapshot,
                        &sql,
                        culprit_model::engine_access::EngineAccess::admitted(owner),
                        culprit_model::CheckEngines::Admitted(&roster).plans(),
                    )
                    .unwrap()
                }[0]
                .subject
                .name,
                subject,
                "{sql}"
            );
            let expected = format!("{rewritten} {target};");
            assert_lint_rewrite(&snapshot, &sql, Some(&expected));
            assert_eq!(
                {
                    let snapshot: &crate::SnapshotDraft = &snapshot;
                    let roster =
                        culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                    let owner = roster.require(&snapshot.server.engine).unwrap();
                    crate::analysis::apply_sql_fixes_in(
                        snapshot,
                        &sql,
                        culprit_model::engine_access::EngineAccess::admitted(owner),
                        culprit_model::CheckEngines::Admitted(&roster).plans(),
                    )
                    .unwrap()
                },
                (expected, 1)
            );
        }
        assert_lint_rewrite(&source, &format!(r#"{command} "order";"#), None);
        assert_no_index_owner(&source, &format!(r#"{command} missing."order";"#));
    }
}

#[test]
fn maintenance_edits_require_the_diagnostic_table_and_keep_its_source_spelling() {
    let mut snapshot = lint_target_snapshot("public", "Orders");
    let mut lower = snapshot.tables[0].clone();
    lower.name = "orders".into();
    snapshot.tables.push(lower);
    let mut east = snapshot.tables[1].clone();
    east.schema = "east".into();
    snapshot.tables.push(east);

    for (command, rewritten) in [("VACUUM FULL", "VACUUM (ANALYZE)"), ("REINDEX TABLE", "REINDEX TABLE CONCURRENTLY")] {
        for input in ["public.OrDeRs", r#"public."orders""#, r#"public."Orders""#, "east.orders"] {
            let sql = format!("{command} {input};");
            let expected = format!("{rewritten} {input};");
            let wrong_case_first = matches!(input, "public.OrDeRs" | r#"public."orders""#);
            if wrong_case_first {
                assert_eq!(
                    {
                        let snapshot: &crate::SnapshotDraft = &snapshot;
                        let roster =
                            culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine))
                                .unwrap();
                        let owner = roster.require(&snapshot.server.engine).unwrap();
                        crate::analysis::lint_sql_in(
                            snapshot,
                            &sql,
                            culprit_model::engine_access::EngineAccess::admitted(owner),
                            culprit_model::CheckEngines::Admitted(&roster).plans(),
                        )
                        .unwrap()
                    }[0]
                    .subject
                    .name,
                    "public.Orders",
                    "{sql}"
                );
                assert_lint_rewrite(&snapshot, &sql, None);
            } else {
                assert_lint_rewrite(&snapshot, &sql, Some(&expected));
                assert_eq!(
                    {
                        let snapshot: &crate::SnapshotDraft = &snapshot;
                        let roster =
                            culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine))
                                .unwrap();
                        let owner = roster.require(&snapshot.server.engine).unwrap();
                        crate::analysis::apply_sql_fixes_in(
                            snapshot,
                            &sql,
                            culprit_model::engine_access::EngineAccess::admitted(owner),
                            culprit_model::CheckEngines::Admitted(&roster).plans(),
                        )
                        .unwrap()
                    },
                    (expected.clone(), 1)
                );
            }
            if wrong_case_first {
                let mut lower_first = snapshot.clone();
                lower_first.tables.swap(0, 1);
                assert_lint_rewrite(&lower_first, &sql, Some(&expected));
                assert_eq!(
                    {
                        let snapshot: &crate::SnapshotDraft = &lower_first;
                        let roster =
                            culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine))
                                .unwrap();
                        let owner = roster.require(&snapshot.server.engine).unwrap();
                        crate::analysis::apply_sql_fixes_in(
                            snapshot,
                            &sql,
                            culprit_model::engine_access::EngineAccess::admitted(owner),
                            culprit_model::CheckEngines::Admitted(&roster).plans(),
                        )
                        .unwrap()
                    },
                    (expected, 1)
                );
            }
        }
        assert_lint_rewrite(&snapshot, &format!("{command} orders;"), None);
        let mut missing = snapshot.clone();
        missing.tables.truncate(1);
        assert_lint_rewrite(&missing, &format!("{command} public.orders;"), None);
        let reserved = lint_target_snapshot("select", "order");
        let sql = format!(r#"{command} "select"."order";"#);
        let expected = format!(r#"{rewritten} "select"."order";"#);
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &reserved;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::apply_sql_fixes_in(
                    snapshot,
                    &sql,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_model::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            },
            (expected, 1)
        );
    }
}

#[test]
fn foreign_key_index_renders_statement_keys_without_repairing_them() {
    let snapshot = lint_target_snapshot("public", "orders");
    for token in ["MixedName", r#""group""#, r#""a""b""#, r#""a.b""#, r#""column DESC""#] {
        let sql = format!("ALTER TABLE public.orders ADD CONSTRAINT fk FOREIGN KEY ({token}) REFERENCES parent (id);");
        let (output, count) = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                &sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(count, 1, "{sql}");
        assert!(output.contains(&format!("ON public.orders ({token});")), "{output}");
    }
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        let mut snapshot = snapshot.clone();
        snapshot.server.engine = engine.clone();
        let sql = "ALTER TABLE public.orders ADD CONSTRAINT fk FOREIGN KEY (GrOuP) REFERENCES parent (id);";
        assert_lint_rewrite(&snapshot, sql, None);
        assert!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::lint_sql_in(
                    snapshot,
                    sql,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_model::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }[0]
            .summary
            .contains("(GrOuP)")
        );
    }
}

#[test]
fn anonymous_constraint_examples_use_a_placeholder() {
    let snapshot = lint_target_snapshot("public", "orders");
    for (clause, expected) in [
        ("ADD CHECK (amount > 0)", "VALIDATE CONSTRAINT <constraint_name>;"),
        ("ADD UNIQUE (amount)", "ADD CONSTRAINT <constraint_name> UNIQUE USING INDEX <index_name>;"),
    ] {
        let findings = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &format!("ALTER TABLE public.orders {clause};"),
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        let summary = &findings[0].fix.as_ref().unwrap().summary;
        assert!(summary.contains(expected), "{summary}");
    }
}

#[test]
fn statement_spans_follow_the_dialect_backslash_default() {
    for (engine, first) in [
        (culprit_portable_roster::engine_ids::POSTGRES, r"ALTER TABLE orders ADD COLUMN path text DEFAULT 'C:\';"),
        (culprit_portable_roster::engine_ids::MYSQL, r"ALTER TABLE orders ADD COLUMN path text DEFAULT 'C:\\';"),
        (culprit_portable_roster::engine_ids::POSTGRES, r"ALTER TABLE orders ADD COLUMN path text DEFAULT E'C:\\';"),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            r"ALTER TABLE orders ADD COLUMN path text DEFAULT E'C:\';still inside';",
        ),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            r"ALTER TABLE orders ADD COLUMN path text DEFAULT e'C:\';still inside';",
        ),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            r"ALTER TABLE orders ADD COLUMN path text DEFAULT 1#E'C:\';still inside';",
        ),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            r"ALTER TABLE orders ADD COLUMN path text DEFAULT 1+E'C:\';still inside';",
        ),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            r"ALTER TABLE orders ADD COLUMN path text DEFAULT ends_in_e'C:\';",
        ),
        (
            culprit_portable_roster::engine_ids::POSTGRES,
            r"ALTER TABLE orders ADD COLUMN path text DEFAULT E'it''s C:\';still inside';",
        ),
        (
            culprit_portable_roster::engine_ids::MYSQL,
            r"ALTER TABLE orders ADD COLUMN path text DEFAULT 'C:\';still inside';",
        ),
    ] {
        let mut snapshot = lint_target_snapshot("public", "orders");
        snapshot.server.engine = engine.clone();
        let first = first.replacen("ADD COLUMN path", "ADD COLUMN stamp timestamp DEFAULT uuid(), ADD COLUMN path", 1);
        let second = "CREATE INDEX idx_path ON orders (path);";
        let script = format!("{first}\n{second}");
        let findings = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &script,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert!(findings.iter().any(|f| f.facts.statement.as_ref().unwrap().sql == first), "{script}");
        let source = findings
            .iter()
            .find_map(|f| f.facts.statement.as_ref().filter(|statement| statement.sql == second))
            .unwrap_or_else(|| panic!("{script}"));
        assert_eq!((source.start, source.end, source.line), (first.len() + 1, script.len(), 2));
    }
}

#[test]
fn postgres_create_and_fk_edits_require_the_named_table() {
    let mut snapshot = lint_target_snapshot("west", "Orders");
    for (schema, name) in [("west", "orders"), ("east", "orders")] {
        let mut table = snapshot.tables[0].clone();
        table.schema = schema.into();
        table.name = name.into();
        snapshot.tables.push(table);
    }
    for input in [r#"west."Orders""#, "east.orders"] {
        let source = format!("CREATE INDEX idx_new ON {input} (parent_id);");
        let expected = format!("CREATE INDEX CONCURRENTLY idx_new ON {input} (parent_id);");
        assert_lint_rewrite(&snapshot, &source, Some(&expected));
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::apply_sql_fixes_in(
                    snapshot,
                    &source,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_model::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            },
            (expected, 1)
        );
        let fk = format!("ALTER TABLE {input} ADD FOREIGN KEY (parent_id) REFERENCES parent (id);");
        let (output, count) = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                &fk,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(count, 1);
        assert!(output.contains(&format!("ON {input} (parent_id);\n{fk}")), "{output}");
    }
    for source in [
        "CREATE INDEX idx_new ON orders (parent_id);",
        "ALTER TABLE orders ADD FOREIGN KEY (parent_id) REFERENCES parent (id);",
        "CREATE INDEX idx_new ON west.OrDeRs (parent_id);",
        "ALTER TABLE west.OrDeRs ADD FOREIGN KEY (parent_id) REFERENCES parent (id);",
    ] {
        assert_lint_rewrite(&snapshot, source, None);
    }
    let unresolved = lint_target_snapshot("west", "Orders");
    for (unique, missing) in [
        ("CREATE INDEX idx_new ON west.\"Orders\" (parent_id);", "CREATE INDEX idx_new ON west.orders (parent_id);"),
        (
            "ALTER TABLE west.\"Orders\" ADD FOREIGN KEY (parent_id) REFERENCES parent (id);",
            "ALTER TABLE west.orders ADD FOREIGN KEY (parent_id) REFERENCES parent (id);",
        ),
    ] {
        let expected = {
            let snapshot: &crate::SnapshotDraft = &unresolved;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                unique,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        let actual = {
            let snapshot: &crate::SnapshotDraft = &unresolved;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                missing,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(actual[0].id, expected[0].id);
        assert_eq!(actual[0].subject.name, expected[0].subject.name);
        assert_eq!(actual[0].severity, expected[0].severity);
        assert_lint_rewrite(&unresolved, missing, None);
    }
}

#[test]
fn mysql_edits_resolve_exact_table_and_index_within_the_on_clause() {
    let mut snapshot = index_targets();
    snapshot.server.engine = culprit_portable_roster::engine_ids::MYSQL;
    let drop = "DROP INDEX `order` ON west.orders;";
    let replacement = "ALTER TABLE west.orders DROP INDEX `order`, ALGORITHM=INPLACE, LOCK=NONE;";
    assert_lint_rewrite(&snapshot, drop, Some(replacement));
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                drop,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        (replacement.into(), 1)
    );
    assert_no_index_owner(&snapshot, "DROP INDEX `order` ON missing.orders;");
    for sql in [
        "DROP INDEX `order` ON east.orders;",
        "DROP INDEX `order` ON orders;",
        "DROP INDEX `order` ON west.Orders;",
        "DROP INDEX `order`;",
    ] {
        assert_lint_rewrite(&snapshot, sql, None);
    }
    let mut case_variant = snapshot.tables[0].clone();
    case_variant.name = "Orders".into();
    snapshot.tables.push(case_variant);
    for (statement, option) in [
        ("CREATE INDEX idx_new ON {target} (id)", " ALGORITHM=INPLACE LOCK=NONE;"),
        ("ALTER TABLE {target} ADD COLUMN comment varchar(120)", ", ALGORITHM=INPLACE, LOCK=NONE;"),
    ] {
        let qualified = statement.replace("{target}", "`east`.`orders`");
        let sql = format!("{qualified};");
        let expected = format!("{qualified}{option}");
        assert_lint_rewrite(&snapshot, &sql, Some(&expected));
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::apply_sql_fixes_in(
                    snapshot,
                    &sql,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_model::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            },
            (expected, 1)
        );
        for target in ["orders", "west.orders", "east.Orders"] {
            assert_lint_rewrite(&snapshot, &format!("{};", statement.replace("{target}", target)), None);
        }
    }
}

#[test]
fn mssql_create_index_edit_requires_exact_unambiguous_spelling() {
    let mut snapshot =
        serde_json::from_str::<Snapshot>(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    let mut table = snapshot.tables[0].clone();
    table.schema = "west".into();
    table.name = "Orders".into();
    table.rows = Some(1_000_000.0);
    snapshot.tables = vec![table.clone()];
    table.schema = "east".into();
    snapshot.tables.push(table.clone());
    table.name = "orders".into();
    snapshot.tables.push(table);
    let exact = "CREATE INDEX idx_new ON [west].[Orders] (id)";
    assert_lint_rewrite(&snapshot, &format!("{exact};"), Some(&format!("{exact} WITH (ONLINE = ON);")));
    for target in ["Orders", "west.orders", "east.Orders"] {
        assert_lint_rewrite(&snapshot, &format!("CREATE INDEX idx_new ON {target} (id);"), None);
    }
}

#[test]
fn alter_examples_preserve_statement_tokens_independently_of_the_diagnostic_match() {
    let snapshot = lint_target_snapshot("select", "order");
    for (clause, example) in [
        (r#"ADD CONSTRAINT "group" CHECK ("from" > 0)"#, r#"VALIDATE CONSTRAINT "group""#),
        ("ADD CONSTRAINT SELECT CHECK (id > 0)", "VALIDATE CONSTRAINT SELECT"),
        ("ADD CONSTRAINT Positive CHECK (id > 0)", "VALIDATE CONSTRAINT Positive"),
        (r#"ADD CONSTRAINT "group" UNIQUE ("from")"#, r#"ADD CONSTRAINT "group" UNIQUE USING INDEX <index_name>"#),
        (
            r#"ADD COLUMN "group" timestamptz DEFAULT clock_timestamp()"#,
            r#"ALTER COLUMN "group" SET DEFAULT clock_timestamp()"#,
        ),
        (r#"ADD CONSTRAINT "A.""B" CHECK (id > 0)"#, r#"VALIDATE CONSTRAINT "A.""B""#),
        (
            "ADD COLUMN CreatedAt timestamptz DEFAULT clock_timestamp()",
            "ALTER COLUMN CreatedAt SET DEFAULT clock_timestamp()",
        ),
    ] {
        let findings = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &format!(r#"ALTER TABLE "select"."order" {clause};"#),
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        let fix = findings[0].fix.as_ref().unwrap();
        assert_eq!(findings[0].subject.name, "select.order");
        assert!(fix.summary.contains(&format!(r#"ALTER TABLE "select"."order" {example};"#)), "{}", fix.summary);
    }

    let missing = lint_target_snapshot("public", "Orders");
    let sql = "ALTER TABLE public.orders ADD CONSTRAINT Positive CHECK (id > 0);";
    let findings = {
        let snapshot: &crate::SnapshotDraft = &missing;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let fix = findings[0].fix.as_ref().unwrap();
    assert!(fix.summary.contains("ALTER TABLE public.orders VALIDATE CONSTRAINT Positive;"));
    assert_lint_rewrite(&missing, sql, None);
}

#[test]
fn scripts_keep_unqualified_vacuum_and_mysql_drop_bound_at_runtime() {
    let snapshot = lint_target_snapshot("public", "orders");
    let sql = "CREATE TEMP TABLE orders (id int); VACUUM FULL orders;";
    assert_lint_rewrite(&snapshot, sql, Some("VACUUM (ANALYZE) orders;"));
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        ("CREATE TEMP TABLE orders (id int); VACUUM (ANALYZE) orders;".into(), 1),
    );
    let fk = "ALTER TABLE orders ADD FOREIGN KEY (\"MixedName\") REFERENCES parent (id);";
    let (output, count) = {
        let snapshot: &crate::SnapshotDraft = &snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::apply_sql_fixes_in(
            snapshot,
            fk,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(count, 1);
    assert!(output.contains(&format!("ON orders (\"MixedName\");\n{fk}")), "{output}");

    let mut snapshot = index_targets();
    snapshot.tables.truncate(1);
    snapshot.indexes.truncate(1);
    snapshot.indexes[0].name = "idx".into();
    snapshot.server.engine = culprit_portable_roster::engine_ids::MYSQL;
    let sql = "USE east; DROP INDEX idx ON orders;";
    let replacement = "ALTER TABLE orders DROP INDEX idx, ALGORITHM=INPLACE, LOCK=NONE;";
    assert_lint_rewrite(&snapshot, sql, Some(replacement));
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        (format!("USE east; {replacement}"), 1)
    );
}

#[test]
fn vacuum_with_extra_relations_or_columns_has_no_edit() {
    let snapshot = index_targets();
    for sql in ["VACUUM FULL west.orders, east.orders;", "VACUUM (FULL, ANALYZE) west.orders (name, id), east.orders;"]
    {
        assert_lint_rewrite(&snapshot, sql, None);
    }
    assert_lint_rewrite(&snapshot, "VACUUM (FULL, ANALYZE) west.orders (name, id);", None);
}

#[test]
fn mssql_index_with_storage_placement_has_no_edit() {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    snapshot.tables[0].schema = "west".into();
    snapshot.tables[0].name = "Orders".into();
    snapshot.tables[0].rows = Some(1_000_000.0);
    for clause in [
        "ON [PRIMARY]",
        "ON [by_customer] (id)",
        "FILESTREAM_ON [file_data]",
        "ON[PRIMARY]",
        "ON[tenant_range](id)",
        "FILESTREAM_ON[Archive]",
        "INCLUDE ([extra])",
    ] {
        assert_lint_rewrite(&snapshot, &format!("CREATE CLUSTERED INDEX idx ON west.Orders (id) {clause};"), None);
    }
    assert_lint_rewrite(
        &snapshot,
        "CREATE INDEX idx ON west.Orders ([ON]);",
        Some("CREATE INDEX idx ON west.Orders ([ON]) WITH (ONLINE = ON);"),
    );
}

#[test]
fn sqlite_fk_index_preserves_the_authors_schema_and_table_tokens() {
    let mut snapshot = lint_target_snapshot("main", "Orders");
    snapshot.server.engine = culprit_portable_roster::engine_ids::SQLITE;
    for (source, prefix) in [
        ("main.[Orders]", "main."),
        ("[Orders]", ""),
        (r#""main".[Orders]"#, r#""main"."#),
        ("`main`.[Orders]", "`main`."),
    ] {
        let sql = format!("ALTER TABLE {source} ADD FOREIGN KEY ([ParentID]) REFERENCES parent (id);");
        let (output, count) = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                &sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(count, 1, "{sql}");
        assert!(
            output.starts_with(&format!(
                "CREATE INDEX IF NOT EXISTS {prefix}\"ix_orders_parentid\"\n    ON [Orders] ([ParentID]);"
            )),
            "{output}"
        );
    }
}

#[test]
fn rewrites_require_the_complete_supported_shape() {
    let postgres = index_targets();
    let mut mysql = postgres.clone();
    mysql.server.engine = culprit_portable_roster::engine_ids::MYSQL;

    for (snapshot, plain, expected, extra) in [
        (&postgres, "VACUUM FULL west.orders;", "VACUUM (ANALYZE) west.orders;", "VACUUM (FULL, VERBOSE) west.orders;"),
        (
            &postgres,
            "REINDEX TABLE west.orders;",
            "REINDEX TABLE CONCURRENTLY west.orders;",
            "REINDEX TABLE west.orders FILLFACTOR;",
        ),
        (
            &postgres,
            r#"REINDEX INDEX west."order";"#,
            r#"REINDEX INDEX CONCURRENTLY west."order";"#,
            r#"REINDEX INDEX west."order" LOGGING;"#,
        ),
        (
            &postgres,
            r#"DROP INDEX west."order";"#,
            r#"DROP INDEX CONCURRENTLY IF EXISTS west."order";"#,
            r#"DROP INDEX west."order" RESTRICT;"#,
        ),
        (
            &postgres,
            "CREATE INDEX idx ON west.orders (id DESC);",
            "CREATE INDEX CONCURRENTLY idx ON west.orders (id DESC);",
            "CREATE INDEX idx ON west.orders (id DESC) INCLUDE (parent_id);",
        ),
        (
            &mysql,
            "DROP INDEX `order` ON west.orders;",
            "ALTER TABLE west.orders DROP INDEX `order`, ALGORITHM=INPLACE, LOCK=NONE;",
            "DROP INDEX `order` ON west.orders WAIT 2;",
        ),
        (
            &mysql,
            "CREATE INDEX idx ON west.orders (id);",
            "CREATE INDEX idx ON west.orders (id) ALGORITHM=INPLACE LOCK=NONE;",
            "CREATE INDEX idx ON west.orders (id) COMMENT 'local';",
        ),
        (
            &mysql,
            "ALTER TABLE west.orders ADD COLUMN marker varchar(12) NULL;",
            "ALTER TABLE west.orders ADD COLUMN marker varchar(12) NULL, ALGORITHM=INPLACE, LOCK=NONE;",
            "ALTER TABLE west.orders ADD COLUMN marker varchar(12) NULL AFTER id;",
        ),
    ] {
        assert_lint_rewrite(snapshot, plain, Some(expected));
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::apply_sql_fixes_in(
                    snapshot,
                    plain,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_model::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            },
            (expected.into(), 1)
        );
        assert_lint_rewrite(snapshot, extra, None);
    }
    for sql in [
        r#"REINDEX (TABLESPACE "Archive Cold") TABLE west.orders;"#,
        r#"REINDEX (TABLESPACE "Archive Cold") INDEX west."order";"#,
    ] {
        assert_lint_rewrite(&postgres, sql, None);
    }
    let fk = "ALTER TABLE west.orders ADD FOREIGN KEY (parent_id) REFERENCES parent (id);";
    assert_lint_rewrite(
        &postgres,
        fk,
        Some("CREATE INDEX CONCURRENTLY ix_orders_parent_id\n    ON west.orders (parent_id);"),
    );
    let extra = "ALTER TABLE west.orders ADD FOREIGN KEY (parent_id) REFERENCES parent (id) ON DELETE CASCADE;";
    assert_lint_rewrite(&postgres, extra, None);
}

#[test]
fn executable_mysql_comments_cannot_authorize_an_edit() {
    let mut snapshot = index_targets();
    snapshot.tables.truncate(1);
    snapshot.indexes.truncate(1);
    snapshot.indexes[0].name = "idx".into();
    snapshot.server.engine = culprit_portable_roster::engine_ids::MYSQL;
    for statement in [
        "ALTER TABLE {comment} orders ADD FOREIGN KEY (parent_id) REFERENCES parent (id);",
        "DROP INDEX idx ON {comment} orders;",
        "CREATE INDEX idx ON {comment} orders (id);",
        "ALTER TABLE {comment} orders ADD COLUMN marker integer;",
    ] {
        for comment in ["/*!80000 east. */", "/*M! east. */"] {
            assert_lint_rewrite(&snapshot, &statement.replace("{comment}", comment), None);
        }
    }
    for sql in [
        "/*! ALTER TABLE audit DROP COLUMN flag */ DROP INDEX idx ON orders;",
        "DROP INDEX idx ON orders /*M! WAIT 1 */;",
        "DROP INDEX idx ON orders /*! WAIT 1 */",
        "DROP /* inside */ INDEX idx ON orders;",
        "DROP INDEX /* inside */ idx ON orders;",
        "DROP INDEX idx ON orders /* inside */;",
    ] {
        assert_lint_rewrite(&snapshot, sql, None);
    }
    let sql = "/* before */ DROP INDEX idx ON orders; /* after */ -- next";
    let fix = "ALTER TABLE orders DROP INDEX idx, ALGORITHM=INPLACE, LOCK=NONE;";
    assert_lint_rewrite(&snapshot, sql, Some(fix));
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        (format!("/* before */ {fix} /* after */ -- next"), 1)
    );
    let sql = "CREATE /* inside */ INDEX idx ON orders (id) -- after\n  ;";
    let fix = "CREATE /* inside */ INDEX idx ON orders (id) ALGORITHM=INPLACE LOCK=NONE -- after\n  ;";
    assert_lint_rewrite(&snapshot, sql, Some(fix));
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        (fix.into(), 1)
    );
    let sql = "ALTER TABLE orders ADD COLUMN marker integer -- after";
    let fix = "ALTER TABLE orders ADD COLUMN marker integer, ALGORITHM=INPLACE, LOCK=NONE;";
    assert_lint_rewrite(&snapshot, sql, Some(fix));
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        (format!("{fix} -- after"), 1)
    );
}

#[test]
fn alter_examples_share_the_full_source_target_span() {
    let snapshot = lint_target_snapshot("public", "west");
    for (clause, sql) in [
        ("ADD CONSTRAINT positive CHECK (id > 0)", "VALIDATE CONSTRAINT positive;"),
        ("ADD CONSTRAINT uq UNIQUE (id)", "ADD CONSTRAINT uq UNIQUE USING INDEX <index_name>;"),
        ("ADD COLUMN stamp timestamp DEFAULT clock_timestamp()", "ALTER COLUMN stamp SET DEFAULT clock_timestamp();"),
    ] {
        for (target, expected) in [("west . orders", "west . orders"), ("west .. orders", "<table>")] {
            let findings = {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::lint_sql_in(
                    snapshot,
                    &format!("ALTER TABLE {target} ADD COLUMN marker integer, {clause};"),
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_model::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            };
            assert_eq!(findings.len(), 1);
            let fix = findings[0].fix.as_ref().unwrap();
            assert!(fix.summary.contains(&format!("ALTER TABLE {expected} {sql}")), "{}", fix.summary);
            assert!(fix.sql.is_none());
        }
    }
    let sql = "VACUUM FULL west . orders;";
    assert_lint_rewrite(&snapshot, sql, None);
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }[0]
        .subject
        .name,
        "public.west"
    );
}

#[test]
fn sqlite_unqualified_fk_index_requires_the_main_schema() {
    let mut snapshot = lint_target_snapshot("east", "orders");
    snapshot.server.engine = culprit_portable_roster::engine_ids::SQLITE;
    let bare = "ALTER TABLE orders ADD FOREIGN KEY (CustomerId) REFERENCES parent (id);";
    assert_lint_rewrite(&snapshot, bare, None);
    let qualified = "ALTER TABLE east.orders ADD FOREIGN KEY (CustomerId) REFERENCES parent (id);";
    let (output, edits) = {
        let snapshot: &crate::SnapshotDraft = &snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::apply_sql_fixes_in(
            snapshot,
            qualified,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(edits, 1);
    assert!(
        output.starts_with("CREATE INDEX IF NOT EXISTS east.\"ix_orders_customerid\"\n    ON orders (CustomerId);")
    );
}

#[test]
fn corrected_literal_boundaries_keep_the_vacuum_finding_without_an_edit() {
    let snapshot = lint_target_snapshot("public", "orders");
    for sql in [
        r"CREATE TABLE path_demo (txt text DEFAULT 'C:\'); VACUUM FULL orders;",
        r"SELECT ends_in_e'C:\'; VACUUM FULL orders;",
        r"SET standard_conforming_strings = off; SELECT 'C:\'; VACUUM FULL orders; y';",
    ] {
        assert_lint_rewrite(&snapshot, sql, None);
        let findings = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "sql-lint:vacuum-full:public.orders");
        assert_eq!(findings[0].facts.statement.as_ref().unwrap().sql, "VACUUM FULL orders;");
    }

    let sql = r"SELECT E'C:\';still inside'; VACUUM FULL orders;";
    assert_lint_rewrite(&snapshot, sql, Some("VACUUM (ANALYZE) orders;"));
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        (r"SELECT E'C:\';still inside'; VACUUM (ANALYZE) orders;".into(), 1)
    );
}

#[test]
fn mysql_lint_edits_require_agreement_in_every_quoting_mode() {
    let mut snapshot = lint_target_snapshot("public", "orders");
    snapshot.server.engine = culprit_portable_roster::engine_ids::MYSQL;
    let foreign_key = "ALTER TABLE orders ADD FOREIGN KEY (ParentId) REFERENCES parent (id);";
    for sql in [
        format!(r"SET sql_mode='NO_BACKSLASH_ESCAPES'; SELECT 'C:\' # ignored'; {foreign_key}"),
        format!(r#"SELECT "C:\"; {foreign_key} rest";"#),
    ] {
        assert_lint_rewrite(&snapshot, &sql, None);
        let findings = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(findings[0].facts.statement.as_ref().unwrap().sql, foreign_key);
    }
}

#[test]
fn literal_carriage_returns_withhold_edits_and_crlf_does_not() {
    let mut mysql = lint_target_snapshot("public", "orders");
    mysql.server.engine = culprit_portable_roster::engine_ids::MYSQL;
    let foreign_key = "ALTER TABLE orders ADD FOREIGN KEY (ParentId) REFERENCES parent (id);";
    for comment in ["# hold;", "-- hold;"] {
        let bare = format!("{comment}\r{foreign_key}");
        assert!(
            {
                let snapshot: &crate::SnapshotDraft = &mysql;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::lint_sql_in(
                    snapshot,
                    &bare,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_model::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .is_empty()
        );
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &mysql;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::apply_sql_fixes_in(
                    snapshot,
                    &bare,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_model::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            },
            (bare.clone(), 0)
        );
        let crlf = format!("{comment}\r\n{foreign_key}");
        let findings = {
            let snapshot: &crate::SnapshotDraft = &mysql;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &crlf,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(findings.len(), 1);
        assert!(findings[0].fix.as_ref().unwrap().sql.is_some());
        let (output, edits) = {
            let snapshot: &crate::SnapshotDraft = &mysql;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                &crlf,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(edits, 1);
        assert!(output.starts_with(&format!("{comment}\r\nCREATE INDEX")));
        assert!(output.ends_with(foreign_key));
    }
    let postgres = lint_target_snapshot("public", "orders");
    assert_lint_rewrite(&postgres, "VACUUM FULL orders;\r", None);
    let bare = "-- note\rVACUUM FULL orders;";
    assert_lint_rewrite(&postgres, bare, None);
    let findings = {
        let snapshot: &crate::SnapshotDraft = &postgres;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            bare,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(findings[0].facts.statement.as_ref().unwrap().sql, "VACUUM FULL orders;");
}

#[test]
fn trailing_mysql_hash_comment_keeps_its_semicolon() {
    let mut snapshot = index_targets();
    snapshot.server.engine = culprit_portable_roster::engine_ids::MYSQL;
    snapshot.tables.truncate(1);
    snapshot.indexes.truncate(1);
    snapshot.indexes[0].name = "idx#1".into();

    let sql = "DROP INDEX `idx#1` ON orders # keep; text";
    let expected = "ALTER TABLE orders DROP INDEX `idx#1`, ALGORITHM=INPLACE, LOCK=NONE; # keep; text";
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        (expected.into(), 1)
    );
}

#[test]
fn mysql_hash_comments_cannot_supply_lint_statements() {
    let mut snapshot = index_targets();
    snapshot.server.engine = culprit_portable_roster::engine_ids::MYSQL;
    snapshot.tables.truncate(1);
    snapshot.indexes.truncate(1);
    snapshot.indexes[0].name = "idx".into();

    let foreign_key = "ALTER TABLE orders ADD FOREIGN KEY (ParentId) REFERENCES parent (id);";
    let hidden_fk = format!("# hold; {foreign_key}");
    for sql in [hidden_fk.clone(), format!("SELECT 1; {hidden_fk}"), format!("SELECT id FROM orders{hidden_fk}")] {
        assert!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::lint_sql_in(
                    snapshot,
                    &sql,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_model::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            }
            .is_empty(),
            "{sql}"
        );
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::apply_sql_fixes_in(
                    snapshot,
                    &sql,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_model::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            },
            (sql, 0)
        );
    }
    let active = format!("{hidden_fk}\n{foreign_key}");
    let findings = {
        let snapshot: &crate::SnapshotDraft = &snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &active,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].subject.name, "west.orders");
    assert_eq!(findings[0].facts.statement.as_ref().unwrap().sql, foreign_key);
    let replacement = "ALTER TABLE orders DROP INDEX idx, ALGORITHM=INPLACE, LOCK=NONE;";
    for (sql, comment) in [
        ("DROP INDEX idx ON orders # keep this text", " # keep this text"),
        ("DROP INDEX idx ON orders; # keep this text", " # keep this text"),
        ("DROP INDEX idx ON orders#keep this text", "#keep this text"),
    ] {
        assert_lint_rewrite(&snapshot, sql, Some(replacement));
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::apply_sql_fixes_in(
                    snapshot,
                    sql,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_model::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            },
            (format!("{replacement}{comment}"), 1)
        );
    }
    let mut clickhouse = snapshot.clone();
    clickhouse.server.engine = culprit_portable_roster::engine_ids::CLICKHOUSE;
    let invalid_hash = "DROP INDEX idx ON orders#keep this text";
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &clickhouse;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                invalid_hash,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        (invalid_hash.into(), 0)
    );
    let bare_cr = "DROP INDEX idx ON orders# keep\rthis text";
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                bare_cr,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        (bare_cr.into(), 0)
    );

    let advice = "ALTER TABLE orders ADD COLUMN stamp INT DEFAULT uuid();";
    let hidden = format!("# hold; {advice}");
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &hidden,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty()
    );
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                &hidden,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        (hidden.clone(), 0)
    );
    let active = format!("{hidden}\n{advice}");
    let findings = {
        let snapshot: &crate::SnapshotDraft = &snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            &active,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].facts.statement.as_ref().unwrap().sql, advice);
    let fix = findings[0].fix.as_ref().unwrap();
    assert!(fix.summary.contains("ALTER COLUMN stamp"), "{}", fix.summary);

    for prefix in ["SELECT 'quoted#value'; ", "SELECT `quoted#name`; ", "SELECT 1 # trailing\n; "] {
        let source = format!("{prefix}DROP INDEX idx ON orders;");
        assert_lint_rewrite(&snapshot, &source, Some(replacement));
        assert_eq!(
            {
                let snapshot: &crate::SnapshotDraft = &snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::apply_sql_fixes_in(
                    snapshot,
                    &source,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_model::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            },
            (format!("{prefix}{replacement}"), 1)
        );
    }
    let source = format!("DROP INDEX idx ON orders; SELECT id FROM orders{hidden_fk}");
    let expected = format!("{replacement} SELECT id FROM orders{hidden_fk}");
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                &source,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        (expected, 1)
    );
}

#[test]
fn postgres_array_brackets_neither_hide_nor_invent_statement_boundaries() {
    let lint_in = |snapshot: &Snapshot, sql: &str| {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let apply_in = |snapshot: &Snapshot, sql: &str| {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::apply_sql_fixes_in(
            snapshot,
            sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };

    // PostgreSQL has no bracket-quoted identifiers and E'...' always enables backslash escapes in
    // every modeled mode, so input 1 is two deterministic statements (VACUUM FULL is rewritten) and
    // input 2 is one SELECT containing VACUUM FULL inside the E'...' literal (zero findings, no edit).
    let snapshot = lint_target_snapshot("public", "orders");
    let sql = r"SELECT ARRAY[E'C:\'];still inside']; VACUUM FULL orders;";
    let findings = lint_in(&snapshot, sql);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].id, "sql-lint:vacuum-full:public.orders");
    assert_eq!(
        crate::test_support::granted_fix(&snapshot, findings[0].fix.as_ref().unwrap()).as_deref(),
        Some("VACUUM (ANALYZE) orders;")
    );
    assert_eq!(apply_in(&snapshot, sql), (r"SELECT ARRAY[E'C:\'];still inside']; VACUUM (ANALYZE) orders;".into(), 1));

    let sql = r"SELECT ARRAY[E'C:\']; VACUUM FULL orders; still inside'];";
    assert!(lint_in(&snapshot, sql).is_empty());
    assert_eq!(apply_in(&snapshot, sql), (sql.into(), 0));
}

#[test]
fn postgres_array_boundaries_cannot_supply_editable_statements() {
    let lint_in = |snapshot: &Snapshot, sql: &str| {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let apply_in = |snapshot: &Snapshot, sql: &str| {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::apply_sql_fixes_in(
            snapshot,
            sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let assert_no_edit = |snapshot: &Snapshot, sql: &str| {
        let findings = lint_in(snapshot, sql);
        assert!(
            findings.iter().all(|finding| finding.fix.as_ref().is_none_or(|fix| fix.sql.is_none())),
            "{:?}: expected no fix SQL for {sql}, got {findings:?}",
            snapshot.server.engine
        );
        assert_eq!(apply_in(snapshot, sql), (sql.into(), 0), "{:?}: {sql}", snapshot.server.engine);
    };

    // 1. Plain (non-E') strings inside ARRAY[...] where modeled standard_conforming_strings modes
    //    disagree about where the literal ends never supply an editable statement on PostgreSQL or YugabyteDB.
    let snapshot = lint_target_snapshot("public", "orders");
    for sql in [
        r"SELECT ARRAY['C:\'];still inside']; VACUUM FULL orders;",
        r"SELECT ARRAY['C:\']; VACUUM FULL orders; still inside'];",
    ] {
        assert_no_edit(&snapshot, sql);
    }
    let mut yugabyte_array = lint_target_snapshot("main", "orders");
    yugabyte_array.server.engine = culprit_portable_roster::engine_ids::YUGABYTE;
    for sql in [
        r"SELECT ARRAY['C:\'];still inside']; ALTER TABLE orders ADD FOREIGN KEY (ParentId) REFERENCES parent (id);",
        r"SELECT ARRAY['C:\']; ALTER TABLE orders ADD FOREIGN KEY (ParentId) REFERENCES parent (id); still inside'];",
    ] {
        assert_no_edit(&yugabyte_array, sql);
    }

    // 2a. Plain (not E-prefixed) strings with backslash-quote where modeled backslash modes diverge
    //     never supply an automatic edit (even when semicolons happen to align across modes).
    let main_orders = lint_target_snapshot("main", "orders");
    let mut mysql = main_orders.clone();
    mysql.server.engine = culprit_portable_roster::engine_ids::MYSQL;
    for sql in [r"SELECT 'C:\'; VACUUM FULL orders; SELECT '';", r"SELECT 'a\'', 'b\''; VACUUM FULL orders;"] {
        let findings = lint_in(&snapshot, sql);
        assert_eq!(findings.len(), 1, "{sql}");
        assert_eq!(findings[0].id, "sql-lint:vacuum-full:public.orders");
        assert_no_edit(&snapshot, sql);
    }
    for sql in [
        r"SELECT 'C:\'; CREATE INDEX idx ON orders (id); SELECT '';",
        r"SELECT 'a\'', 'b\''; CREATE INDEX idx ON orders (id);",
    ] {
        assert_no_edit(&mysql, sql);
    }

    // 2b. Unterminated strings, dollar-quotes, block comments, and quoted identifiers fail closed.
    for sql in [
        "SELECT 'unterminated; VACUUM FULL orders;",
        "SELECT $tag$unterminated; VACUUM FULL orders;",
        "/* unterminated; VACUUM FULL orders;",
        "/* outer /* inner */ VACUUM FULL orders;",
        "SELECT \"unterminated; VACUUM FULL orders;",
        "VACUUM FULL orders; SELECT 'unterminated",
        "VACUUM FULL orders; SELECT $tag$unterminated",
        "VACUUM FULL orders; /* unterminated",
    ] {
        assert_no_edit(&snapshot, sql);
    }

    // 2c. On engines where `[...]` is a quoted identifier, text inside brackets never becomes a
    //     statement and trailing unclosed strings still suppress edits across the script.
    let mut sqlite = main_orders.clone();
    sqlite.server.engine = culprit_portable_roster::engine_ids::SQLITE;
    let mut mssql: Snapshot = serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    mssql.tables = main_orders.tables.clone();
    let foreign_key = "ALTER TABLE orders ADD FOREIGN KEY (ParentId) REFERENCES parent (id);";
    for (bracket_snap, fixable) in [(&mssql, "CREATE INDEX idx ON orders (id);"), (&sqlite, foreign_key)] {
        let input_1 = format!(r"SELECT ARRAY[E'C:\'];still inside']; {fixable}");
        assert!(lint_in(bracket_snap, &input_1).is_empty(), "{:?}: {input_1}", bracket_snap.server.engine);
        assert_no_edit(bracket_snap, &input_1);

        let input_2 = format!(r"SELECT ARRAY[E'C:\']; {fixable} still inside'];");
        assert_no_edit(bracket_snap, &input_2);

        let inside_bracket = format!(r"SELECT ARRAY[E'C:\'; {fixable} still inside'];");
        assert!(
            lint_in(bracket_snap, &inside_bracket).is_empty(),
            "{:?}: {inside_bracket}",
            bracket_snap.server.engine
        );
        assert_no_edit(bracket_snap, &inside_bracket);

        let plain_bracket = format!("SELECT [{fixable}];");
        assert!(lint_in(bracket_snap, &plain_bracket).is_empty(), "{:?}: {plain_bracket}", bracket_snap.server.engine);
        assert_no_edit(bracket_snap, &plain_bracket);
    }

    // 2d. A fixable statement appearing only inside a string, comment, or quoted identifier
    //     never produces findings or edits on any engine that has a rewrite rule.
    let mut yugabyte = main_orders.clone();
    yugabyte.server.engine = culprit_portable_roster::engine_ids::YUGABYTE;
    for (eng_snap, fixable, open_q, close_q) in [
        (&main_orders, "VACUUM FULL orders;", "\"", "\""),
        (&yugabyte, foreign_key, "\"", "\""),
        (&mysql, "CREATE INDEX idx ON orders (id);", "`", "`"),
        (&sqlite, foreign_key, "\"", "\""),
        (&sqlite, foreign_key, "[", "]"),
        (&mssql, "CREATE INDEX idx ON orders (id);", "[", "]"),
        (&mssql, "CREATE INDEX idx ON orders (id);", "\"", "\""),
    ] {
        for wrapped in [
            format!("SELECT '{fixable}';"),
            format!("SELECT /* {fixable} */ 1;"),
            format!("-- {fixable}"),
            format!("SELECT {open_q}{fixable}{close_q};"),
        ] {
            assert!(lint_in(eng_snap, &wrapped).is_empty(), "{:?}: {wrapped}", eng_snap.server.engine);
            assert_no_edit(eng_snap, &wrapped);
        }
    }
}

#[test]
fn ambiguous_double_quotes_refuse_edits_on_sql_server_and_mysql() {
    let lint_in = |snapshot: &Snapshot, sql: &str| {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let apply_in = |snapshot: &Snapshot, sql: &str| {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::apply_sql_fixes_in(
            snapshot,
            sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };

    let main_orders = lint_target_snapshot("main", "orders");
    let mut mysql = main_orders.clone();
    mysql.server.engine = culprit_portable_roster::engine_ids::MYSQL;
    let mut mssql: Snapshot = serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    mssql.tables = main_orders.tables.clone();

    for snapshot in [&mssql, &mysql] {
        for sql in [
            r#"CREATE INDEX "idx" ON "orders" (id);"#,
            r#"ALTER TABLE "orders" ADD FOREIGN KEY ("ParentId") REFERENCES "parent" ("id");"#,
            r#"SELECT "orders" FROM t; CREATE INDEX idx ON orders (id);"#,
        ] {
            let findings = lint_in(snapshot, sql);
            assert!(
                findings.iter().all(|finding| finding.fix.as_ref().is_none_or(|fix| fix.sql.is_none())),
                "{:?}: double-quoted ambiguity must refuse fix SQL for {sql}, got {findings:?}",
                snapshot.server.engine
            );
            assert_eq!(apply_in(snapshot, sql), (sql.into(), 0), "{:?}: {sql}", snapshot.server.engine);
        }
    }
}

#[test]
fn core_boundaries_allow_edits_for_ordinary_scripts() {
    let postgres = lint_target_snapshot("main", "orders");
    let mut yugabyte = postgres.clone();
    yugabyte.server.engine = culprit_portable_roster::engine_ids::YUGABYTE;
    let mut mysql = postgres.clone();
    mysql.server.engine = culprit_portable_roster::engine_ids::MYSQL;
    let mut sqlite = postgres.clone();
    sqlite.server.engine = culprit_portable_roster::engine_ids::SQLITE;
    let mut mssql: Snapshot = serde_json::from_str(include_str!("../../../../../../fixtures/mssql-demo.json")).unwrap();
    mssql.tables = postgres.tables.clone();

    let foreign_key = "ALTER TABLE orders ADD FOREIGN KEY (ParentId) REFERENCES parent (id);";
    for (snapshot, statement, replacement_or_prefix) in [
        (&postgres, "VACUUM FULL orders;", "VACUUM (ANALYZE) orders;"),
        (&yugabyte, foreign_key, "CREATE INDEX ix_orders_parentid"),
        (&mysql, "CREATE INDEX idx ON orders (id);", "CREATE INDEX idx ON orders (id) ALGORITHM=INPLACE LOCK=NONE;"),
        (&sqlite, foreign_key, "CREATE INDEX IF NOT EXISTS \"ix_orders_parentid\""),
        (&mssql, "CREATE INDEX idx ON orders (id);", "CREATE INDEX idx ON orders (id) WITH (ONLINE = ON);"),
    ] {
        let sql = format!("SELECT 1; /* leading */ {statement} -- trailing");
        let findings = {
            let snapshot: &crate::SnapshotDraft = snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(findings.len(), 1, "{:?}: {sql}", snapshot.server.engine);
        let fix = crate::test_support::granted_fix(snapshot, findings[0].fix.as_ref().unwrap()).unwrap();
        assert!(fix.starts_with(replacement_or_prefix), "{fix}");
        let (output, edits) = {
            let snapshot: &crate::SnapshotDraft = snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                &sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(edits, 1, "{:?}: {sql}", snapshot.server.engine);
        assert!(output.starts_with("SELECT 1; /* leading */"));
        assert!(output.contains(replacement_or_prefix), "{output}");
        assert!(output.ends_with(" -- trailing"), "{output}");
    }

    // ClickHouse has no automatic SQL for these rules. Its advice still names the established table.
    let mut clickhouse = postgres;
    clickhouse.server.engine = culprit_portable_roster::engine_ids::CLICKHOUSE;
    let sql = "SELECT 1; /* leading */ ALTER TABLE orders ADD COLUMN stamp UInt32 DEFAULT rand(); -- trailing";
    assert_lint_rewrite(&clickhouse, sql, None);
    let findings = {
        let snapshot: &crate::SnapshotDraft = &clickhouse;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            sql,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let fix = findings[0].fix.as_ref().unwrap();
    assert!(fix.summary.contains("ALTER TABLE orders"), "{}", fix.summary);
}

#[test]
fn alter_examples_reject_a_partial_unicode_delimited_target() {
    let mut snapshot = lint_target_snapshot("public", r#"U&"orders"#);
    for name in ["orders", "u"] {
        let mut table = snapshot.tables[0].clone();
        table.name = name.into();
        snapshot.tables.push(table);
    }
    for target in [r#"U&"orders""#, r#"U&"orders" UESCAPE '!'"#] {
        let sql = format!("ALTER TABLE {target} ADD COLUMN a int, ADD CONSTRAINT ck CHECK (a > 0);");
        assert_lint_rewrite(&snapshot, &sql, None);
        let findings = {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                &sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].subject.name, r#"public.U&"orders"#);
        let fix = findings[0].fix.as_ref().unwrap();
        assert!(fix.summary.contains("ALTER TABLE <table> VALIDATE CONSTRAINT ck;"), "{}", fix.summary);
    }
}

#[test]
fn lint_declines_opaque_table_names() {
    let mut snapshot = lint_target_snapshot("sample", "“a//b”");
    snapshot.server.engine = culprit_portable_roster::engine_ids::CLICKHOUSE;
    let mut table = snapshot.tables[0].clone();
    table.name = "a//b".into();
    snapshot.tables.push(table.clone());
    table.schema = "“sample”".into();
    snapshot.tables.push(table);

    let opaque = ["TRUNCATE TABLE “a//b”", "TRUNCATE TABLE sample.“a//b”", r#"TRUNCATE TABLE “sample”."a//b""#];
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let engine = culprit_model::engine_access::EngineAccess::admitted(owner);
    let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
    let limited = |sql: &str| {
        let outcome = super::lint_sql_outcome_in(&snapshot, sql, engine, plans).unwrap();
        assert_eq!(outcome.limitations, [super::SqlLintLimitation::OpaqueIdentifier]);
        assert_eq!(
            super::lint_sql_in(&snapshot, sql, engine, plans).unwrap_err().code,
            culprit_model::error::ErrorCode::InvalidInput
        );
        assert_eq!(super::apply_sql_fixes_in(&snapshot, sql, engine, plans).unwrap(), (sql.to_owned(), 0));
        outcome.findings
    };
    for sql in opaque {
        assert!(limited(sql).is_empty());
    }
    let ascii = r#"TRUNCATE TABLE sample."a//b""#;
    let findings = limited(&format!("{}; {ascii}", opaque[0]));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].subject.name, "sample.a//b");
    assert_eq!(findings[0].facts.statement.as_ref().unwrap().sql, ascii);
    assert!(findings[0].fix.as_ref().and_then(|fix| fix.sql.as_ref()).is_none());
}

/// The statement path used by native checks sees the same identifiable
/// relation as migration lint, including a refused plan's text fallback.
fn native_statement_count(
    snapshot: &Snapshot,
    schema: &str,
    table: &str,
    profile: &culprit_model::Profile,
    plans: culprit_model::CheckPlans<'_>,
) -> usize {
    let target = crate::analysis::support::table_target(snapshot, schema, table);
    snapshot
        .queries()
        .iter()
        .filter(|query| {
            let Some(reading) =
                culprit_check_kit::statement_handle::ApplicationPlan::for_query(query, profile, Some(plans))
            else {
                return false;
            };
            target.access(&query.text, reading.portable(), reading.grammar).is_some()
        })
        .count()
}

#[test]
fn plan_free_workload_requires_an_identifiable_relation() {
    use culprit_check_kit::sql_lint::SqlLintWorkload;
    use culprit_portable_roster::engine_ids;

    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot = lint_target_snapshot("sample", "records");
    snapshot.server.database = "db".into();
    let references = |snapshot: &mut Snapshot, engine, sql: &str| {
        snapshot.server.engine = engine;
        let queries = &mut snapshot.workload.as_mut().unwrap().queries;
        queries.truncate(1);
        let query = &mut queries[0];
        query.text = sql.into();
        query.plan = None;
        query.last_seen = None;
        query.executions = 10.0;

        let owner = roster.require(&snapshot.server.engine).unwrap();
        let profile = super::EngineAccess::admitted(owner).profile();
        let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
        let catalog = super::catalog(snapshot);
        let workload = culprit_checks::sql_lint::workload::observe(
            &catalog,
            snapshot.workload.as_ref(),
            &snapshot.sources,
            profile,
            plans,
        );
        let count = workload.active_queries_touching("sample", "records", None).len();
        assert_eq!(count, native_statement_count(snapshot, "sample", "records", profile, plans), "{sql}");
        count
    };

    for sql in [
        "SELECT records FROM another",
        "SELECT 'records' FROM another",
        "SELECT * FROM another /* FROM sample.records */",
        "SELECT * FROM other.records",
        "SELECT * FROM foreign_db.sample.records",
        "SELECT * FROM elsewhere.db.sample.records",
        r#"SELECT * FROM sample."Records""#,
        "WITH records AS (SELECT * FROM other) SELECT * FROM records",
        r#"WITH first AS (SELECT 1), "records"(id) AS MATERIALIZED (SELECT 2) SELECT * FROM records"#,
        "SELECT * FROM sample.records_archive",
        r#"SELECT * FROM "sample.records""#,
        "SELECT * FROM records()",
    ] {
        assert_eq!(references(&mut snapshot, engine_ids::POSTGRES, sql), 0, "{sql}");
    }
    for (engine, sql) in [
        (engine_ids::POSTGRES, "SELECT id FROM records"),
        (engine_ids::POSTGRES, "WITH records AS (SELECT * FROM sample.records) SELECT * FROM records"),
        (engine_ids::POSTGRES, "WITH records AS (SELECT 1) SELECT * FROM records; SELECT * FROM records"),
        (engine_ids::POSTGRES, r#"SELECT * FROM (SELECT * FROM "sample"."records") t"#),
        (engine_ids::YUGABYTE, "WITH r AS (SELECT * FROM ONLY sample.records) SELECT * FROM r"),
        (engine_ids::MYSQL, "SELECT * FROM other JOIN `sample` . `records` r ON r.id=other.id"),
        (engine_ids::CLICKHOUSE, "SELECT * FROM sample.records"),
        (engine_ids::MSSQL, "UPDATE [db].[sample].[records] SET [a] = 2"),
        (engine_ids::SQLITE, "INSERT INTO sample.records (id) VALUES (10)"),
    ] {
        assert_eq!(references(&mut snapshot, engine, sql), 1, "{sql}");
    }

    let mut other = snapshot.tables[0].clone();
    other.schema = "other".into();
    snapshot.tables.push(other);
    assert_eq!(references(&mut snapshot, engine_ids::POSTGRES, "SELECT * FROM records"), 0);
    assert_eq!(references(&mut snapshot, engine_ids::POSTGRES, "SELECT * FROM sample.records"), 1);
}

#[test]
fn repeated_ddl_targets_link_only_live_queries_on_each_observed_column() {
    let mut snapshot = lint_target_snapshot("shop", "orders");
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let mut row = queries[0].clone();
    row.plan = None;
    row.last_seen = None;
    queries.clear();
    for (id, sql, executions) in [
        ("price", "SELECT price FROM shop.orders", 10.0),
        ("once", "SELECT price, quantity FROM shop.orders", 1.0),
        ("elsewhere", "SELECT quantity FROM reporting.orders", 10.0),
        ("quantity", "SELECT quantity FROM shop.orders /* price */", 10.0),
    ] {
        row.id = id.into();
        row.text = sql.into();
        row.executions = executions;
        queries.push(row.clone());
    }
    let roster = culprit_portable_roster::builtin_roster();
    let access = culprit_model::EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap());
    let statements = "ALTER TABLE shop.orders DROP COLUMN price; ALTER TABLE shop.orders DROP COLUMN quantity;";
    let result =
        super::lint_sql_outcome_in(&snapshot, statements, access, culprit_model::CheckPlans::new(&roster)).unwrap();
    assert!(result.limitations.is_empty());
    for name in ["price", "quantity"] {
        let expected = format!("sql-lint:workload-break:shop.orders.{name}");
        let finding = result.findings.iter().find(|f| f.id.as_str() == expected).unwrap();
        assert_eq!(finding.queries.iter().map(|q| q.id.as_str()).collect::<Vec<_>>(), [name]);
    }
}

#[test]
fn lint_workload_matching_ignores_opaque_names() {
    let mut snapshot = lint_target_snapshot("sample", "records");
    snapshot.server.engine = culprit_portable_roster::engine_ids::CLICKHOUSE;
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    queries.truncate(1);
    queries[0].plan = None;
    queries[0].last_seen = None;
    queries[0].text = "SELECT “a//b”.shadow, ordinary FROM records".into();

    let script = r#"ALTER TABLE records DROP COLUMN "“a//b”"; ALTER TABLE records DROP COLUMN shadow; ALTER TABLE records DROP COLUMN ordinary"#;
    let targets: Vec<_> = {
        let snapshot: &crate::SnapshotDraft = &snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::lint_sql_in(
            snapshot,
            script,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_model::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    }
    .into_iter()
    .map(|f| f.id.clone())
    .collect();
    assert_eq!(targets, ["sql-lint:workload-break:sample.records.ordinary"]);

    let mut table = snapshot.tables[0].clone();
    table.name = "“a//b”".into();
    snapshot.tables.push(table);
    snapshot.workload.as_mut().unwrap().queries[0].text = "SELECT * FROM “a//b”".into();
    assert!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::lint_sql_in(
                snapshot,
                r#"DROP TABLE "“a//b”""#,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        }
        .is_empty()
    );
    for sql in ["INSERT INTO sample.“a//b” VALUES (1)", "INSERT INTO sample . “a//b” VALUES (1)"] {
        assert_eq!(
            {
                let engine_id = culprit_portable_roster::engine_ids::CLICKHOUSE;
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
                let owner = roster.require(&engine_id).unwrap();
                culprit_model::sql::write_relation_for_grammar(sql, owner.grammar())
            },
            None,
            "{sql}"
        );
    }
    assert_eq!(
        {
            let engine_id = culprit_portable_roster::engine_ids::CLICKHOUSE;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            culprit_model::sql::write_relation_for_grammar(
                "INSERT INTO sample.records SELECT “a//b” FROM other",
                owner.grammar(),
            )
        },
        Some(crate::analysis::plan_fixture::relation("sample.records").unwrap()),
    );
}

#[test]
fn native_quote_forms_do_not_truncate_diagnostic_spans() {
    for (engine, sql) in [
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "SELECT 1 AS “a//b”, 2; SELECT 3"),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "SELECT $1$a# b$1$, 2; SELECT 3"),
        (culprit_portable_roster::engine_ids::SQLITE, "SELECT $arg(--note), 2; SELECT 3"),
        (culprit_portable_roster::engine_ids::POSTGRES, "SELECT E'a' -- note\n'b\\' -- sample', 2; SELECT 3"),
    ] {
        let spans = super::lex::split_statement_spans(sql, {
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
            let owner = roster.require(&engine).unwrap();
            owner.grammar()
        });
        let (first, second) = sql.split_once(';').unwrap();
        assert_eq!(
            spans.iter().map(|s| &sql[s.start..s.end]).collect::<Vec<_>>(),
            [format!("{first};"), second.trim().into()]
        );
    }
    let routine = "CREATE FUNCTION sample() RETURNS INT LANGUAGE javascript AS $$return 1;$$";
    let sql = format!("{routine}; SELECT 3");
    assert_eq!(
        super::lex::split_statements(&sql, {
            let engine_id = culprit_portable_roster::engine_ids::MYSQL;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.grammar()
        }),
        [routine, "SELECT 3"],
    );
}

#[test]
fn slash_comments_keep_quotes_out_of_diagnostic_spans() {
    use super::lex::split_statements;

    let sql = "SELECT 1 // note 'sample\n+ 2;\nSELECT 3";
    assert_eq!(
        split_statements(sql, {
            let engine_id = culprit_portable_roster::engine_ids::CLICKHOUSE;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.grammar()
        }),
        ["SELECT 1 \n+ 2", "SELECT 3"]
    );
    assert_eq!(
        split_statements(sql, {
            let engine_id = culprit_portable_roster::engine_ids::POSTGRES;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.grammar()
        }),
        [sql]
    );
}

#[test]
fn bare_cr_does_not_end_lf_only_comments() {
    use super::lex::split_statements;

    let sql = "SELECT 1 -- note\r'sample\n+ 2;\nSELECT 3";
    for engine in [
        culprit_portable_roster::engine_ids::CLICKHOUSE,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::SQLITE,
    ] {
        assert_eq!(
            split_statements(sql, {
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
                let owner = roster.require(&engine).unwrap();
                owner.grammar()
            }),
            ["SELECT 1 \n+ 2", "SELECT 3"],
            "{engine:?}"
        );
    }
    assert_eq!(
        split_statements(sql, {
            let engine_id = culprit_portable_roster::engine_ids::POSTGRES;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.grammar()
        }),
        ["SELECT 1 \r'sample\n+ 2;\nSELECT 3"]
    );
}

#[test]
fn hash_comments_keep_quotes_out_of_diagnostic_spans() {
    use super::lex::split_statements;

    let sql = "SELECT sample# note 'sample\n+ 2;\nSELECT 3";
    for engine in [culprit_portable_roster::engine_ids::CLICKHOUSE, culprit_portable_roster::engine_ids::MYSQL] {
        assert_eq!(
            split_statements(sql, {
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
                let owner = roster.require(&engine).unwrap();
                owner.grammar()
            }),
            ["SELECT sample\n+ 2", "SELECT 3"],
            "{engine:?}"
        );
    }
    assert_eq!(
        split_statements(sql, {
            let engine_id = culprit_portable_roster::engine_ids::POSTGRES;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.grammar()
        }),
        [sql]
    );
    let invalid = "SELECT 1 #sample; SELECT 2";
    assert_eq!(
        split_statements(invalid, {
            let engine_id = culprit_portable_roster::engine_ids::CLICKHOUSE;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.grammar()
        }),
        ["SELECT 1 #sample", "SELECT 2"]
    );
    assert_eq!(
        split_statements(invalid, {
            let engine_id = culprit_portable_roster::engine_ids::MYSQL;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.grammar()
        }),
        ["SELECT 1"]
    );

    let sql = "CREATE INDEX idx ON orders#batch\n (id);";
    let expected = "CREATE INDEX idx ON orders#batch\n (id) ALGORITHM=INPLACE LOCK=NONE;";
    let mut snapshot = lint_target_snapshot("public", "orders");
    snapshot.server.engine = culprit_portable_roster::engine_ids::MYSQL;
    assert_lint_rewrite(&snapshot, sql, Some(expected));
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        (expected.into(), 1)
    );
    snapshot.server.engine = culprit_portable_roster::engine_ids::CLICKHOUSE;
    assert_eq!(
        {
            let snapshot: &crate::SnapshotDraft = &snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::apply_sql_fixes_in(
                snapshot,
                sql,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        },
        (sql.into(), 0)
    );
}

#[test]
fn non_nesting_comment_keeps_following_diagnostic_spans() {
    use super::lex::{compact_sql, split_statements};

    let sql = "SELECT 1 /* note ' /* inner */ + 2;\nSELECT 3 -- */\n";
    let statements = split_statements(sql, {
        let engine_id = culprit_portable_roster::engine_ids::SQLITE;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
        let owner = roster.require(&engine_id).unwrap();
        owner.grammar()
    });
    assert_eq!(
        statements.iter().map(|statement| compact_sql(statement)).collect::<Vec<_>>(),
        ["SELECT 1 + 2", "SELECT 3"]
    );
    assert_eq!(
        split_statements(sql, {
            let engine_id = culprit_portable_roster::engine_ids::POSTGRES;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.grammar()
        }),
        ["SELECT 1"]
    );
}

#[test]
fn lint_keeps_literal_boundaries_and_disagrees_on_ambiguous_rewrites() {
    use super::{lex::split_statements, rewrite::try_confirmed_statement_spans};
    for engine in [culprit_portable_roster::engine_ids::POSTGRES, culprit_portable_roster::engine_ids::YUGABYTE] {
        let sql = r"SELECT E'a\';still a literal'; SELECT $note$from orders;$note$;";
        let statements = [r"SELECT E'a\';still a literal'", "SELECT $note$from orders;$note$"];
        assert_eq!(
            split_statements(sql, {
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
                let owner = roster.require(&engine).unwrap();
                owner.grammar()
            }),
            statements
        );
        let confirmed = try_confirmed_statement_spans(sql, {
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
            let owner = roster.require(&engine).unwrap();
            owner.grammar()
        })
        .unwrap();
        assert_eq!(
            confirmed.iter().map(|span| &sql[span.clone()]).collect::<Vec<_>>(),
            [r"SELECT E'a\';still a literal';", "SELECT $note$from orders;$note$;",]
        );
    }

    let sql = r#"SELECT "a\"; SELECT 2; rest";"#;
    assert!(
        try_confirmed_statement_spans(sql, {
            let engine_id = culprit_portable_roster::engine_ids::MYSQL;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            owner.grammar()
        })
        .unwrap()
        .is_empty()
    );
}

#[test]
fn admitted_lint_and_rewrite_match_saved_entry_output() {
    let mut snapshot = postgres_snapshot();
    snapshot.tables[0].rows = Some(500_000.0);
    let sql = format!("CREATE INDEX idx_example ON {} (created_at);", snapshot.tables[0].qualified());
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let engine = culprit_model::engine_access::EngineAccess::admitted(
        roster.resolve(&culprit_portable_roster::engine_ids::POSTGRES).unwrap(),
    );
    let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
    let admitted = super::lint_sql_in(&snapshot, &sql, engine, plans).unwrap();
    assert!(!admitted.is_empty());
    // Advice is now persisted with provenance. The granted JSON contract keeps the original SQL bytes.
    let target = culprit_model::AdvicePresentation::granted_for(
        roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap(),
    );
    let displayed = culprit_model::present_json_string(&admitted, target).unwrap();
    assert_eq!(
        culprit_model::plan::digest(displayed.as_bytes()),
        "5dbbe9d81b60b9724e1f5e4b21eed1fde69fa23a8fba3288dac18e39423a06e8",
        "{displayed}"
    );
    let wire = serde_json::to_vec(&admitted).unwrap();
    assert_eq!(culprit_model::plan::digest(&wire), "43abf1169a70509bb5cb6fabb9fe502d632315661d486154261be5b62972e53d");
    let rewritten = super::apply_sql_fixes_in(&snapshot, &sql, engine, plans).unwrap();
    assert_eq!(rewritten.0, "CREATE INDEX CONCURRENTLY idx_example ON public.orders (created_at);");
    assert_eq!(rewritten.1, 1);
}

#[test]
fn admitted_plan_references_require_the_recorded_relation_in_both_consumers() {
    use culprit_check_kit::sql_lint::SqlLintWorkload;
    let mut snapshot = lint_target_snapshot("shop", "orders");
    snapshot.server.database = "app".into();
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let mut query = queries.iter().find(|q| q.plan.is_some()).unwrap().clone();
    query.text = "SELECT * FROM shop.orders".into();
    query.last_seen = None;
    query.executions = 10.0;
    query.plan =
        Some(crate::analysis::plan_fixture::for_owner(query.plan.as_ref().unwrap(), snapshot.server.engine.clone()));
    crate::analysis::plan_fixture::edit(query.plan.as_mut().unwrap(), |plan| {
        plan.root.children.clear();
        plan.root.object = Some("shop.orders".into());
    });
    *queries = vec![query];
    let roster = culprit_portable_roster::builtin_roster();
    let profile = roster.require(&snapshot.server.engine).unwrap().spec();
    let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
    let check = |snapshot: &mut Snapshot, name: &str, expected: usize| {
        let plan = snapshot.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
        crate::analysis::plan_fixture::edit(plan, |plan| {
            plan.root.names.relation = crate::analysis::plan_fixture::relation(name);
        });
        let catalog = super::catalog(snapshot);
        let workload = culprit_checks::sql_lint::workload::observe(
            &catalog,
            snapshot.workload.as_ref(),
            &snapshot.sources,
            profile,
            plans,
        );
        assert_eq!(workload.active_queries_touching("shop", "orders", None).len(), expected, "{name}");
        let touching = native_statement_count(snapshot, "shop", "orders", profile, plans);
        assert_eq!(touching, expected, "{name}");
    };
    for name in ["app.shop.orders", "shop.orders", "orders"] {
        check(&mut snapshot, name, 1);
    }
    for name in ["remote.shop.orders", "other.orders", r#""shop.orders""#, ""] {
        check(&mut snapshot, name, 0);
    }
    let mut other = snapshot.tables[0].clone();
    other.schema = "archive".into();
    snapshot.tables.push(other);
    check(&mut snapshot, "orders", 0);
    check(&mut snapshot, "shop.orders", 1);
}

#[test]
fn refused_plan_lint_references_match_missing_plan() {
    let mut snapshot = lint_target_snapshot("shop", "orders");
    let queries = &mut snapshot.workload.as_mut().unwrap().queries;
    let mut q = queries.iter().find(|q| q.plan.is_some()).unwrap().clone();
    q.text = "SELECT * FROM shop.orders".into();
    q.last_seen = None;
    q.executions = q.executions.max(2.0);
    let mut plan = crate::analysis::plan_fixture::for_owner(
        q.plan.take().as_ref().unwrap(),
        culprit_portable_roster::engine_ids::MYSQL,
    );
    crate::analysis::plan_fixture::edit(&mut plan, |plan| plan.root.children.clear());
    *queries = vec![q];
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(
        roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap(),
    );
    let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
    let sql = "DROP TABLE shop.orders";
    let expected = super::lint_sql_in(&snapshot, sql, access, plans).unwrap();
    assert!(expected.iter().any(|f| f.id == "sql-lint:workload-break:shop.orders"));
    for object in ["shop.other", "shop.orders"] {
        crate::analysis::plan_fixture::edit(&mut plan, |plan| plan.root.object = Some(object.into()));
        snapshot.workload.as_mut().unwrap().queries[0].plan = Some(plan.clone());
        let actual = super::lint_sql_in(&snapshot, sql, access, plans).unwrap();
        assert_eq!(serde_json::to_value(actual).unwrap(), serde_json::to_value(&expected).unwrap(), "{object}");
    }
}
