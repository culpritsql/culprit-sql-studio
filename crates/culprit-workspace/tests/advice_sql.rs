//! Typed advice contracts across storage, disclosure and rendering.
//!
//! 1. Compile-time contracts for product advice and fields that can also hold statements.
//! 2. Saved/wire format refusal of legacy bare-string advice SQL.
//! 3. Byte-identical granted SQL pins across all six engines before migrating producers.
//! 4. Redacted-level preservation of product SQL/schema names and withholding of sensitive/value/expression canaries.

use culprit_core::{Report, ResolvedReport, SnapshotDraft as Snapshot};
use culprit_model::dialect::Online;
use culprit_model::{
    AdviceIndexKeys, AdviceRelation, AdviceSql, EngineId, NewIndexSpec,
    catalog::Setting,
    deadlock::{Deadlock, DeadlockPattern, DeadlockProcess},
};
use culprit_portable_roster::engine_ids;

fn snapshot(name: &str) -> Snapshot {
    let text =
        std::fs::read_to_string(format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).expect("fixture");
    serde_json::from_str(&text).expect("snapshot")
}

fn analyze(snapshot: Snapshot) -> Report {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
}

fn mssql_with_rcsi_off(database: &str) -> Snapshot {
    let mut snapshot = snapshot("mssql-demo.json");
    snapshot.server.database = database.into();
    snapshot.identity.as_mut().expect("native scan identity").database = database.into();
    assert!(snapshot.identity_names_this_database());
    crate::check_analysis::set_database_option(&mut snapshot, "is_read_committed_snapshot_on", "0");
    snapshot
}

/// The fix of a key lookup deadlock, for the database the deadlock happened in.
fn row_versioning(database: &str) -> String {
    let [alter, set] = [
        culprit_mssql_portable::advice_fragments::ALTER_DATABASE,
        culprit_mssql_portable::advice_fragments::SET_RCSI_WITH_ROLLBACK,
    ];
    format!("{}[{database}]{}", alter.as_str(), set.as_str())
}

fn ddl_index(schema: &str, table: &str, name: &str, column: &str) -> culprit_core::IndexStat {
    culprit_core::IndexStat {
        base: culprit_model::catalog::IndexStat {
            schema: schema.into(),
            table: table.into(),
            name: name.into(),
            kind: "btree".into(),
            columns: vec![column.into()],
            include: vec![],
            filter: None,
            is_primary_key: false,
            is_exclusion: false,
            is_unique: false,
            is_clustered: false,
            is_disabled: false,
            state: None,
            maintained: None,
            has_statistics: None,
            size_bytes: None,
            reads: None,
            writes: None,
            seeks: None,
            scans: None,
            lookups: None,
            last_read: None,
            definition: None,
            created_at_latest: None,
            unread_days: None,
            partition_of: None,
            opclasses: None,
            counters_since: None,
            filter_facts: None,
            missing_parts: None,
        },
        native: None,
    }
}

fn set_setting(s: &mut Snapshot, name: &str, value: &str) {
    s.settings.retain(|x| !x.name.eq_ignore_ascii_case(name));
    s.settings.push(Setting { name: name.into(), value: value.into(), default_value: None, scope: "server".into() });
}

#[test]
fn product_generated_sql_fields_are_never_typed_as_strings() {
    use culprit_model::catalog::TableDdlItem;
    use culprit_model::plan::{DeadlockFix, PlanInsight};
    use culprit_model::reports::advice::{IndexCandidate, IndexCleanup, TableAdvice};
    use culprit_model::reports::dashboard::Tile;
    use culprit_model::reports::digest::{DigestIndexCreate, DigestIndexDrop};
    use culprit_model::reports::drift::DriftItem;
    use culprit_model::{AdviceSql, CapabilityAction, Fix, SettingChange, SuggestedSql};

    // Type-check the public fields directly, including aliases and fully qualified types.
    let _: fn(&Fix) -> &Option<SuggestedSql> = |f| &f.sql;
    let _: fn(&PlanInsight) -> &Option<AdviceSql> = |f| &f.fix_sql;
    let _: fn(&TableDdlItem) -> &Option<SuggestedSql> = |f| &f.sql;
    let _: fn(&DeadlockFix) -> &Option<AdviceSql> = |f| &f.sql;
    let _: fn(&CapabilityAction) -> &AdviceSql = |f| &f.sql;
    let _: fn(&SettingChange) -> &Option<AdviceSql> = |f| &f.sql;
    let _: fn(&Tile) -> &Option<SuggestedSql> = |f| &f.fix_sql;
    let _: fn(&IndexCandidate) -> &Option<SuggestedSql> = |f| &f.sql;
    let _: fn(&IndexCleanup) -> &Option<SuggestedSql> = |f| &f.sql;
    let _: fn(&TableAdvice) -> &Option<SuggestedSql> = |f| &f.sql;
    let _: fn(&DriftItem) -> &Option<SuggestedSql> = |f| &f.sql;
    let _: fn(&DigestIndexCreate) -> &Option<SuggestedSql> = |f| &f.sql;
    let _: fn(&DigestIndexDrop) -> &Option<SuggestedSql> = |f| &f.sql;
}

#[test]
fn legacy_bare_string_advice_in_saved_wire_types_is_refused() {
    assert!(
        serde_json::from_str::<culprit_model::Fix>(r#"{"summary":"Run vacuum","sql":"VACUUM;","cost":null}"#).is_err(),
        "legacy string Fix.sql must be refused with a typed error"
    );
    assert!(
        serde_json::from_str::<culprit_model::plan::DeadlockFix>(
            r#"{"title":"t","detail":"d","sql":"BEGIN IMMEDIATE;","finding":null,"kind":null}"#
        )
        .is_err(),
        "legacy string DeadlockFix.sql must be refused with a typed error"
    );
    assert!(
        serde_json::from_str::<culprit_model::CapabilityAction>(
            r#"{"sql":"ALTER DATABASE CURRENT SET QUERY_STORE = ON;"}"#
        )
        .is_err(),
        "legacy string CapabilityAction.sql must be refused with a typed error"
    );
    assert!(
        serde_json::from_str::<culprit_model::catalog::TableDdlItem>(r#"{"sql":"CREATE TABLE t (id int);"}"#).is_err(),
        "legacy string TableDdlItem.sql must be refused with a typed error"
    );
    assert!(
        serde_json::from_str::<culprit_model::plan::PlanInsight>(
            r#"{"rule":"scan-filter","area":"index","severity":"high","impact":0.5,"fixed_weight":false,"nodes":[0],"title":"t","detail":"d","fix":"f","fix_sql":"CREATE INDEX ix ON t(a);","verify":"v"}"#
        )
        .is_err(),
        "legacy string PlanInsight.fix_sql must be refused with a typed error"
    );
    assert!(
        serde_json::from_str::<culprit_model::reports::dashboard::Tile>(
            r#"{"key":"statistics","title":"Query statistics","status":"watch","takeaway":"t","detail":null,"metrics":[],"items":[],"fix_sql":"ALTER DATABASE CURRENT SET QUERY_STORE = ON;","next":null}"#
        )
        .is_err(),
        "legacy string Tile.fix_sql must be refused with a typed error"
    );
    assert!(
        serde_json::from_str::<culprit_model::reports::advice::IndexCandidate>(
            r#"{"schema":"public","table":"orders","keys":["a"],"include":[],"source":"plan-scan","reason":"r","sql":"CREATE INDEX ix ON public.orders (a);","widens":null,"queries":[],"requests":[],"db_time_share":null,"lookups":null,"estimated_improvement":null,"table_rows":null,"writes_per_day":null,"write_cost":null,"verify":[],"finding_id":null}"#
        )
        .is_err(),
        "legacy string IndexCandidate.sql must be refused with a typed error"
    );
    assert!(
        serde_json::from_str::<culprit_model::reports::advice::IndexCleanup>(
            r#"{"kind":"unused","schema":"public","table":"orders","index":"ix","keys":["a"],"other":null,"other_keys":[],"size_bytes":null,"reads":null,"writes":null,"reason":"r","sql":"DROP INDEX public.ix;","caveats":[],"finding_id":null}"#
        )
        .is_err(),
        "legacy string IndexCleanup.sql must be refused with a typed error"
    );
    assert!(
        serde_json::from_str::<culprit_model::reports::advice::TableAdvice>(
            r#"{"kind":"scan-heavy","schema":"public","table":"orders","reason":"r","rows":null,"indexes":null,"writes_per_day":null,"full_scans_per_day":null,"rows_scanned_per_day":null,"forwarded_per_day":null,"sql":"ANALYZE public.orders;","queries":[],"finding_id":null}"#
        )
        .is_err(),
        "legacy string TableAdvice.sql must be refused with a typed error"
    );
    assert!(
        serde_json::from_str::<culprit_model::reports::drift::DriftItem>(
            r#"{"kind":"index","presence":"only-a","subject":"ix","title":"t","a":null,"b":null,"sql":"CREATE INDEX ix ON public.orders (a);","sql_for":"b"}"#
        )
        .is_err(),
        "legacy string DriftItem.sql must be refused with a typed error"
    );
}

#[test]
fn granted_dialect_and_deadlock_sql_pins_across_all_six_engines() {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = |id: &EngineId| roster.require(id).unwrap();
    let granted = |id: &EngineId, sql: Option<AdviceSql>| crate::fixture_admission::granted_advice(id, sql.as_ref());
    let create = |id: &EngineId, index: &NewIndexSpec| granted(id, owner(id).dialect().create_index_advice(index));
    let drop_index = |id: &EngineId, schema: &str, table: &str| {
        granted(id, owner(id).dialect().drop_index_advice(schema, table, "ix_old"))
    };
    let analyze = |id: &EngineId, schema: &str, table: &str| {
        granted(id, owner(id).dialect().refresh_statistics_advice(AdviceRelation::Qualified { schema, table }))
    };
    let ending = |id: &EngineId, session: &str| granted(id, owner(id).dialect().end_session_advice(session));

    let keys = vec!["status".to_string(), "created_at DESC".to_string()];
    let include = vec!["total".to_string()];

    // PostgreSQL
    let pg_idx = NewIndexSpec {
        target: AdviceRelation::Qualified { schema: "public", table: "orders" },
        unique: false,
        name: "ix_orders_status",
        keys: AdviceIndexKeys::Catalog(&keys),
        include: &include,
        filter: Some("status = 'open'"),
        online: Online::Yes,
        parts: &[],
    };
    assert_eq!(
        create(&engine_ids::POSTGRES, &pg_idx).as_deref(),
        Some(
            "CREATE INDEX CONCURRENTLY ix_orders_status\n    ON public.orders (status, created_at DESC)\n    INCLUDE (total)\n    WHERE status = 'open';"
        )
    );
    assert_eq!(
        drop_index(&engine_ids::POSTGRES, "public", "orders").as_deref(),
        Some("DROP INDEX CONCURRENTLY public.ix_old;")
    );
    assert_eq!(analyze(&engine_ids::POSTGRES, "public", "orders").as_deref(), Some("ANALYZE public.orders;"));
    assert_eq!(ending(&engine_ids::POSTGRES, "42").as_deref(), Some("SELECT pg_terminate_backend(42);"));

    // YugabyteDB
    let yb_idx = NewIndexSpec { target: AdviceRelation::Qualified { schema: "public", table: "orders" }, ..pg_idx };
    assert_eq!(
        create(&engine_ids::YUGABYTE, &yb_idx).as_deref(),
        Some(
            "CREATE INDEX ix_orders_status\n    ON public.orders (status ASC, created_at DESC)\n    INCLUDE (total)\n    WHERE status = 'open';"
        )
    );
    assert_eq!(drop_index(&engine_ids::YUGABYTE, "public", "orders").as_deref(), Some("DROP INDEX public.ix_old;"));
    assert_eq!(analyze(&engine_ids::YUGABYTE, "public", "orders").as_deref(), Some("ANALYZE public.orders;"));

    // MySQL
    let my_idx = NewIndexSpec {
        target: AdviceRelation::Qualified { schema: "shop", table: "orders" },
        unique: false,
        name: "ix_orders_status",
        keys: AdviceIndexKeys::Catalog(&keys[..1]),
        include: &[],
        filter: None,
        online: Online::Yes,
        parts: &[],
    };
    assert_eq!(
        create(&engine_ids::MYSQL, &my_idx).as_deref(),
        Some("CREATE INDEX `ix_orders_status`\n    ON `shop`.`orders` (`status`)\n    ALGORITHM=INPLACE LOCK=NONE;")
    );
    assert_eq!(
        drop_index(&engine_ids::MYSQL, "shop", "orders").as_deref(),
        Some("ALTER TABLE `shop`.`orders` DROP INDEX `ix_old`, ALGORITHM=INPLACE, LOCK=NONE;")
    );
    assert_eq!(analyze(&engine_ids::MYSQL, "shop", "orders").as_deref(), Some("ANALYZE TABLE `shop`.`orders`;"));
    assert_eq!(ending(&engine_ids::MYSQL, "42").as_deref(), Some("KILL 42;"));

    // SQL Server
    let ms = owner(&engine_ids::MSSQL);
    let ms_idx = NewIndexSpec { target: AdviceRelation::Qualified { schema: "dbo", table: "orders" }, ..pg_idx };
    assert_eq!(
        create(&engine_ids::MSSQL, &ms_idx).as_deref(),
        Some(
            "CREATE NONCLUSTERED INDEX [ix_orders_status]\n    ON [dbo].[orders] ([status], [created_at] DESC)\n    INCLUDE ([total])\n    WHERE status = 'open'\n    WITH (ONLINE = ON);"
        )
    );
    assert_eq!(
        drop_index(&engine_ids::MSSQL, "dbo", "orders").as_deref(),
        Some("DROP INDEX [ix_old] ON [dbo].[orders];")
    );
    assert_eq!(analyze(&engine_ids::MSSQL, "dbo", "orders").as_deref(), Some("UPDATE STATISTICS [dbo].[orders];"));
    assert_eq!(ending(&engine_ids::MSSQL, "42").as_deref(), Some("KILL 42;"));

    // SQLite
    let sq_idx = NewIndexSpec {
        target: AdviceRelation::Qualified { schema: "main", table: "orders" },
        unique: false,
        name: "ix_orders_status",
        keys: AdviceIndexKeys::Catalog(&keys[..1]),
        include: &[],
        filter: Some("status = 'open'"),
        online: Online::No,
        parts: &[],
    };
    assert_eq!(
        create(&engine_ids::SQLITE, &sq_idx).as_deref(),
        Some(
            "CREATE INDEX IF NOT EXISTS \"main\".\"ix_orders_status\"\n    ON \"orders\" (\"status\")\n    WHERE status = 'open';\n-- SQLite builds an index under the database's write lock: writers wait until it finishes."
        )
    );
    assert_eq!(
        drop_index(&engine_ids::SQLITE, "main", "orders").as_deref(),
        Some("DROP INDEX IF EXISTS \"main\".\"ix_old\";")
    );
    assert_eq!(analyze(&engine_ids::SQLITE, "main", "orders").as_deref(), Some("ANALYZE \"main\".\"orders\";"));
    assert_eq!(ending(&engine_ids::SQLITE, "42"), None);

    // ClickHouse
    assert_eq!(create(&engine_ids::CLICKHOUSE, &pg_idx), None);
    assert_eq!(
        drop_index(&engine_ids::CLICKHOUSE, "default", "events").as_deref(),
        Some("ALTER TABLE `default`.`events` DROP INDEX `ix_old`;")
    );
    assert_eq!(analyze(&engine_ids::CLICKHOUSE, "default", "events"), None);
    assert_eq!(ending(&engine_ids::CLICKHOUSE, "q-1").as_deref(), Some("KILL QUERY WHERE query_id = 'q-1' SYNC;"));

    // Deadlock RCSI & write-lock hint SQL pins
    let mut dl = Deadlock::new(
        "system_health",
        None,
        vec![
            DeadlockProcess {
                id: "p1".into(),
                session: Some("61".into()),
                victim: true,
                database: Some("shop".into()),
                ..Default::default()
            },
            DeadlockProcess {
                id: "p2".into(),
                session: Some("62".into()),
                victim: false,
                database: Some("shop".into()),
                ..Default::default()
            },
        ],
        vec![
            culprit_model::plan::DeadlockResource {
                id: "r1".into(),
                kind: "keylock".into(),
                object: Some("shop.orders".into()),
                index: Some("PK_orders".into()),
                holders: vec![culprit_model::plan::LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                waiters: vec![culprit_model::plan::LockHolder { process: "p1".into(), mode: Some("S".into()) }],
            },
            culprit_model::plan::DeadlockResource {
                id: "r2".into(),
                kind: "keylock".into(),
                object: Some("shop.orders".into()),
                index: Some("ix_orders_status".into()),
                holders: vec![culprit_model::plan::LockHolder { process: "p1".into(), mode: Some("S".into()) }],
                waiters: vec![culprit_model::plan::LockHolder { process: "p2".into(), mode: Some("X".into()) }],
            },
        ],
    );
    culprit_model::deadlock::classify_in(ms.spec(), &mut dl);
    let rcsi_fix = dl
        .fixes
        .iter()
        .find(|f| f.kind == Some(culprit_model::plan::DeadlockFixKind::ReadCommittedSnapshot))
        .expect("mssql key-lookup deadlock offers RCSI fix");
    let expected = row_versioning("shop");
    let sql = rcsi_fix.sql.as_ref().unwrap();
    for disclosure in [culprit_model::AdviceDisclosure::Granted, culprit_model::AdviceDisclosure::Redacted] {
        let shown = culprit_model::present_advice(sql, disclosure, ms.dialect(), ms.grammar()).unwrap();
        assert_eq!(shown, expected, "{disclosure:?}");
    }
}

#[test]
fn shared_advice_names_the_database_and_withholds_the_values_of_a_setting() {
    // 1. MSSQL config fix naming the database.
    let ms = mssql_with_rcsi_off("canary_mssql_db");
    let ms_report = analyze(ms);
    let rcsi =
        ms_report.findings.iter().find(|f| f.id == "config:read-committed-snapshot").expect("mssql RCSI finding");
    assert_eq!(
        crate::fixture_admission::granted_suggested(
            &engine_ids::MSSQL,
            rcsi.fix.as_ref().and_then(|fix| fix.sql.as_ref())
        )
        .as_deref(),
        Some("ALTER DATABASE [canary_mssql_db] SET READ_COMMITTED_SNAPSHOT ON WITH NO_WAIT;")
    );
    let ms_roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let ms_resolved = ResolvedReport::resolve(&ms_report, &ms_roster).unwrap();
    let ms_redacted = culprit_workspace::presentation::disclosure::report(&ms_resolved).unwrap();
    let rcsi_redacted = ms_redacted
        .findings
        .iter()
        .find(|f| {
            f.check == "config"
                && crate::fixture_admission::granted_suggested(
                    &engine_ids::MSSQL,
                    f.fix.as_ref().and_then(|fix| fix.sql.as_ref()),
                )
                .is_some_and(|s| s.contains("READ_COMMITTED_SNAPSHOT"))
        })
        .expect("redacted RCSI finding");
    let rcsi_redacted_sql = crate::fixture_admission::granted_suggested(
        &engine_ids::MSSQL,
        rcsi_redacted.fix.as_ref().unwrap().sql.as_ref(),
    )
    .unwrap();
    assert_eq!(rcsi_redacted_sql, "ALTER DATABASE [canary_mssql_db] SET READ_COMMITTED_SNAPSHOT ON WITH NO_WAIT;");

    // 2. MySQL's slow_query_log fix carries the scan's log_output value. A setting is no customer data, so it stays.
    let mut my = snapshot("mysql-demo.json");
    set_setting(&mut my, "log_output", "canary_log_target");
    let my_report = analyze(my);
    let slow_log = my_report.findings.iter().find(|f| f.id == "config:slow_query_log").expect("mysql slow_query_log");
    assert_eq!(
        crate::fixture_admission::granted_suggested(
            &engine_ids::MYSQL,
            slow_log.fix.as_ref().and_then(|fix| fix.sql.as_ref())
        )
        .as_deref(),
        Some(
            "SET PERSIST slow_query_log = 'ON';\nSET PERSIST long_query_time = 1;\nSET PERSIST log_output = 'CANARY_LOG_TARGET,TABLE';"
        )
    );
    let my_roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
    let my_resolved = ResolvedReport::resolve(&my_report, &my_roster).unwrap();
    let my_redacted = culprit_workspace::presentation::disclosure::report(&my_resolved).unwrap();
    let slow_redacted_sql = my_redacted
        .findings
        .iter()
        .find_map(|f| {
            crate::fixture_admission::granted_suggested(
                &engine_ids::MYSQL,
                f.fix.as_ref().and_then(|fix| fix.sql.as_ref()),
            )
            .filter(|s| s.contains("slow_query_log"))
        })
        .expect("redacted slow_query_log SQL");
    assert_eq!(
        slow_redacted_sql,
        "SET PERSIST slow_query_log = 'ON';\nSET PERSIST long_query_time = 1;\nSET PERSIST log_output = 'CANARY_LOG_TARGET,TABLE';"
    );
}

#[test]
fn fixtures_reports_are_typed_wire_and_demo_sidecars_match_presentation() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fixtures = root.join("fixtures");
    let mut report_paths = Vec::new();
    for dir in [fixtures.clone(), fixtures.join("report-sections")] {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().is_some_and(|n| n.to_string_lossy().ends_with(".report.json")) {
                report_paths.push(path);
            }
        }
    }
    report_paths.sort();
    assert!(!report_paths.is_empty(), "expected checked-in report fixtures");

    for wire_path in &report_paths {
        let rel = wire_path.strip_prefix(&fixtures).unwrap();
        let wire_text = std::fs::read_to_string(wire_path).unwrap();
        let wire_value: serde_json::Value = serde_json::from_str(&wire_text).unwrap();
        // Saved wire form must never carry bare string advice SQL in findings, insights, or table DDLs.
        for finding in wire_value["findings"].as_array().into_iter().flatten() {
            if let Some(sql) = finding.pointer("/fix/sql")
                && !sql.is_null()
            {
                assert!(sql.is_object(), "{}: finding fix.sql must be typed wire object, got {sql}", rel.display());
            }
        }
        for ddl in wire_value.pointer("/summary/table_ddls").and_then(|v| v.as_array()).into_iter().flatten() {
            assert!(ddl.get("text").is_none(), "{}: saved wire TableDdl must not carry a `text` field", rel.display());
            for item in ddl["items"].as_array().into_iter().flatten() {
                if let Some(sql) = item.get("sql")
                    && !sql.is_null()
                {
                    assert!(
                        sql.is_object(),
                        "{}: TableDdlItem.sql must be typed wire object, got {sql}",
                        rel.display()
                    );
                }
            }
        }

        let sidecar_path = fixtures.join("demo").join(rel);
        assert!(
            sidecar_path.is_file(),
            "missing presented browser sidecar {} for {}",
            sidecar_path.display(),
            rel.display()
        );
        let sidecar_text = std::fs::read_to_string(&sidecar_path).unwrap();
        let sidecar_value: serde_json::Value = serde_json::from_str(&sidecar_text).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let mut report = culprit_model::with_roster_advice_fragments(&roster, None, || {
            serde_json::from_str::<culprit_core::Report>(&wire_text)
        })
        .unwrap();
        // Deserialization discards saved plan views. Rebuild them from the admitted
        // evidence for ordinary reports, as the desktop analysis does before projection.
        if rel.parent().is_some_and(|p| p.as_os_str().is_empty()) {
            let engine = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::annotate_plans_in(
                &mut report.snapshot,
                culprit_model::engine_access::EngineAccess::admitted(engine),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap();
        }
        let admitted = ResolvedReport::resolve(&report, &roster).unwrap();
        let expected = culprit_model::present_json_for_engine(
            &report,
            admitted.snapshot().engine(),
            &roster,
            culprit_model::AdviceDisclosure::Granted,
        )
        .unwrap();
        assert!(sidecar_value == expected, "{}: stale browser projection", rel.display());
        // Presented browser sidecar renders SQL advice to plain strings.
        for finding in sidecar_value["findings"].as_array().into_iter().flatten() {
            if let Some(sql) = finding.pointer("/fix/sql")
                && !sql.is_null()
            {
                assert!(sql.is_string(), "{}: presented sidecar fix.sql must be string, got {sql}", rel.display());
            }
        }
    }
}

fn minimal_deadlock_with_fix(sql: culprit_model::AdviceSql) -> culprit_model::plan::DeadlockReport {
    let mut dl = Deadlock::new("fixture", None, vec![], vec![]);
    dl.fixes.push(culprit_model::plan::DeadlockFix {
        title: "fix".into(),
        detail: "detail".into(),
        sql: Some(sql),
        finding: None,
        kind: None,
        messages: Default::default(),
    });
    culprit_model::plan::DeadlockReport { deadlocks: vec![dl], ..Default::default() }
}

fn table_ddl_with_items(items: Vec<culprit_model::SuggestedSql>) -> culprit_model::catalog::TableDdl {
    culprit_model::catalog::TableDdl::from_items(
        "public",
        "orders",
        false,
        items.into_iter().map(|sql| culprit_model::catalog::TableDdlItem { sql: Some(sql), note: None }).collect(),
    )
}

#[test]
fn forged_product_fragment_is_refused_on_read() {
    let forged_part = r#"{"kind":"product","text":"SELECT 'x'"}"#;
    let forged_advice = format!(r#"{{"parts":[{forged_part}]}}"#);
    let forged_suggested = format!(r#"{{"kind":"advice","parts":[{forged_part}]}}"#);

    assert!(
        serde_json::from_str::<culprit_model::AdvicePart>(forged_part).is_err(),
        "forged AdvicePart::Product must be refused on read"
    );
    assert!(
        serde_json::from_str::<culprit_model::AdviceSql>(&forged_advice).is_err(),
        "forged AdviceSql product fragment must be refused on read"
    );
    assert!(
        serde_json::from_str::<culprit_model::SuggestedSql>(&forged_suggested).is_err(),
        "forged SuggestedSql product fragment must be refused on read (no fallback to Statement)"
    );

    // Forged product fragment inside a real saved PostgreSQL Report (TableDdlItem and DeadlockFix).
    let pg_report = analyze(snapshot("postgres-demo.json"));
    let mut report_with_forged_ddl = serde_json::to_value(&pg_report).unwrap();
    report_with_forged_ddl["summary"]["table_ddls"] = serde_json::json!([{
        "schema": "public",
        "table": "orders",
        "original": false,
        "items": [{"sql": {"kind": "advice", "parts": [{"kind": "product", "text": "SELECT 'x'"}]}}]
    }]);
    assert!(
        serde_json::from_value::<Report>(report_with_forged_ddl).is_err(),
        "Report containing forged product SQL in TableDdlItem must be refused on read"
    );

    let mut report_with_forged_deadlock = serde_json::to_value(&pg_report).unwrap();
    report_with_forged_deadlock["snapshot"]["deadlocks"] = serde_json::json!({
        "since_hours": 24.0,
        "scope": "database",
        "deadlocks": [{
            "id": "dl-forged",
            "at": null,
            "source": "log",
            "processes": [],
            "resources": [],
            "pattern": "cycle",
            "objects": [],
            "headline": "",
            "explanation": "",
            "fixes": [{
                "title": "t",
                "detail": "d",
                "sql": {"parts": [{"kind": "product", "text": "SELECT 'x'"}]},
                "finding": null,
                "kind": null
            }]
        }]
    });
    assert!(
        serde_json::from_value::<Report>(report_with_forged_deadlock).is_err(),
        "Report containing forged product SQL in DeadlockFix must be refused on read"
    );

    // Forged product fragment inside a standalone Snapshot.
    let mut snap_with_forged = serde_json::to_value(&pg_report.snapshot).unwrap();
    snap_with_forged["deadlocks"] = serde_json::json!({
        "since_hours": 24.0,
        "scope": "database",
        "deadlocks": [{
            "id": "dl-forged",
            "at": null,
            "source": "log",
            "processes": [],
            "resources": [],
            "pattern": "cycle",
            "objects": [],
            "headline": "",
            "explanation": "",
            "fixes": [{
                "title": "t",
                "detail": "d",
                "sql": {"parts": [{"kind": "product", "text": "SELECT 'x'"}]},
                "finding": null,
                "kind": null
            }]
        }]
    });
    assert!(
        serde_json::from_value::<Snapshot>(snap_with_forged).is_err(),
        "Snapshot containing forged product SQL in DeadlockFix must be refused on read"
    );
}

#[test]
fn foreign_engine_product_fragment_is_refused_on_report_read() {
    let roster = culprit_portable_roster::builtin_roster();
    let pg = roster.require(&engine_ids::POSTGRES).unwrap();
    let ms = roster.require(&engine_ids::MSSQL).unwrap();
    let my = roster.require(&engine_ids::MYSQL).unwrap();

    // Real advice generated by MSSQL, PG, and MySQL builders.
    let spec = culprit_model::NewIndexSpec {
        target: culprit_model::AdviceRelation::Qualified { schema: "dbo", table: "orders" },
        unique: false,
        name: "ix_orders_status",
        keys: culprit_model::AdviceIndexKeys::Catalog(&["status".into()]),
        include: &[],
        filter: None,
        online: Online::Yes,
        parts: &[],
    };
    let mssql_index = ms.dialect().create_index_advice(&spec).expect("mssql create_index_advice");
    let pg_index = pg.dialect().create_index_advice(&spec).expect("pg create_index_advice");
    let mysql_index = my.dialect().create_index_advice(&spec).expect("mysql create_index_advice");

    // 1. MSSQL fragment injected into a PostgreSQL Report must be refused on read.
    let mut pg_report = analyze(snapshot("postgres-demo.json"));
    pg_report.summary.table_ddls =
        vec![table_ddl_with_items(vec![culprit_model::SuggestedSql::advice(mssql_index.clone())])];
    let pg_with_mssql = serde_json::to_value(&pg_report).unwrap();
    assert!(
        serde_json::from_value::<Report>(pg_with_mssql).is_err(),
        "MSSQL product fragment must be refused when reading a PostgreSQL Report"
    );

    let mut pg_report_dl = analyze(snapshot("postgres-demo.json"));
    pg_report_dl.snapshot.deadlocks = Some(minimal_deadlock_with_fix(mssql_index));
    let pg_dl_with_mssql = serde_json::to_value(&pg_report_dl).unwrap();
    assert!(
        serde_json::from_value::<Report>(pg_dl_with_mssql).is_err(),
        "MSSQL product fragment in DeadlockFix must be refused when reading a PostgreSQL Report"
    );

    // 2. MySQL fragment injected into a PostgreSQL Report must be refused on read.
    let mut pg_report_my = analyze(snapshot("postgres-demo.json"));
    pg_report_my.summary.table_ddls =
        vec![table_ddl_with_items(vec![culprit_model::SuggestedSql::advice(mysql_index)])];
    let pg_with_mysql = serde_json::to_value(&pg_report_my).unwrap();
    assert!(
        serde_json::from_value::<Report>(pg_with_mysql).is_err(),
        "MySQL product fragment must be refused when reading a PostgreSQL Report"
    );

    // 3. PostgreSQL fragment injected into an MSSQL Report must be refused on read.
    let mut ms_report = analyze(snapshot("mssql-demo.json"));
    ms_report.summary.table_ddls =
        vec![table_ddl_with_items(vec![culprit_model::SuggestedSql::advice(pg_index.clone())])];
    let ms_with_pg = serde_json::to_value(&ms_report).unwrap();
    assert!(
        serde_json::from_value::<Report>(ms_with_pg).is_err(),
        "PostgreSQL product fragment must be refused when reading an MSSQL Report"
    );

    // 4. PostgreSQL fragment injected into a SQLite Report must be refused on read.
    let mut sqlite_report = analyze(snapshot("sqlite-demo.json"));
    sqlite_report.summary.table_ddls = vec![table_ddl_with_items(vec![culprit_model::SuggestedSql::advice(pg_index)])];
    let sqlite_with_pg = serde_json::to_value(&sqlite_report).unwrap();
    assert!(
        serde_json::from_value::<Report>(sqlite_with_pg).is_err(),
        "PostgreSQL product fragment must be refused when reading a SQLite Report"
    );
}

#[test]
fn every_engine_advice_builder_fragment_round_trips_through_wire_json() {
    let roster = culprit_portable_roster::builtin_roster();
    let fixtures: &[(&EngineId, &str)] = &[
        (&engine_ids::POSTGRES, "postgres-demo.json"),
        (&engine_ids::MYSQL, "mysql-demo.json"),
        (&engine_ids::MSSQL, "mssql-demo.json"),
        (&engine_ids::SQLITE, "sqlite-demo.json"),
        (&engine_ids::CLICKHOUSE, "clickhouse-demo.json"),
        (&engine_ids::YUGABYTE, "yugabyte-demo.json"),
    ];

    for &(engine_id, fixture_name) in fixtures {
        let engine = roster.require(engine_id).unwrap();
        let dialect = engine.dialect();
        let grammar = engine.grammar();
        let mut advice_samples: Vec<culprit_model::AdviceSql> = Vec::new();

        for (unique, online, filter, include) in [
            (false, Online::Yes, None, vec![]),
            (true, Online::No, Some("status = 'open'"), vec!["total".to_string()]),
            (false, Online::Unknown, None, vec!["total".to_string(), "created_at".to_string()]),
        ] {
            let spec = culprit_model::NewIndexSpec {
                target: culprit_model::AdviceRelation::Qualified { schema: "app", table: "orders" },
                unique,
                name: "ix_orders_cust",
                keys: culprit_model::AdviceIndexKeys::Catalog(&["customer_id".into(), "created_at DESC".into()]),
                include: &include,
                filter,
                online,
                parts: &[],
            };
            if let Some(sql) = dialect.create_index_advice(&spec) {
                advice_samples.push(sql);
            }
        }
        if let Some(sql) = dialect.drop_index_advice("app", "orders", "ix_orders_cust") {
            advice_samples.push(sql);
        }
        if let Some(sql) = dialect
            .refresh_statistics_advice(culprit_model::AdviceRelation::Qualified { schema: "app", table: "orders" })
        {
            advice_samples.push(sql);
        }
        if let Some(sql) = dialect.end_session_advice("42") {
            advice_samples.push(sql);
        }

        // Deadlock fixes (LockConversion + KeyLookup RCSI when applicable).
        for mut dl in [
            Deadlock::new(
                "fixture",
                None,
                vec![
                    DeadlockProcess {
                        id: "p1".into(),
                        session: Some("1".into()),
                        victim: true,
                        database: Some("shop".into()),
                        ..Default::default()
                    },
                    DeadlockProcess {
                        id: "p2".into(),
                        session: Some("2".into()),
                        victim: false,
                        database: Some("shop".into()),
                        ..Default::default()
                    },
                ],
                vec![culprit_model::plan::DeadlockResource {
                    id: "r1".into(),
                    kind: "keylock".into(),
                    object: Some("app.orders".into()),
                    index: Some("PK_orders".into()),
                    holders: vec![
                        culprit_model::plan::LockHolder { process: "p1".into(), mode: Some("S".into()) },
                        culprit_model::plan::LockHolder { process: "p2".into(), mode: Some("S".into()) },
                    ],
                    waiters: vec![
                        culprit_model::plan::LockHolder { process: "p1".into(), mode: Some("X".into()) },
                        culprit_model::plan::LockHolder { process: "p2".into(), mode: Some("X".into()) },
                    ],
                }],
            ),
            Deadlock::new(
                "fixture",
                None,
                vec![
                    DeadlockProcess {
                        id: "p1".into(),
                        session: Some("1".into()),
                        victim: true,
                        database: Some("shop".into()),
                        ..Default::default()
                    },
                    DeadlockProcess {
                        id: "p2".into(),
                        session: Some("2".into()),
                        victim: false,
                        database: Some("shop".into()),
                        ..Default::default()
                    },
                ],
                vec![
                    culprit_model::plan::DeadlockResource {
                        id: "r1".into(),
                        kind: "keylock".into(),
                        object: Some("app.orders".into()),
                        index: Some("PK_orders".into()),
                        holders: vec![culprit_model::plan::LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                        waiters: vec![culprit_model::plan::LockHolder { process: "p1".into(), mode: Some("S".into()) }],
                    },
                    culprit_model::plan::DeadlockResource {
                        id: "r2".into(),
                        kind: "keylock".into(),
                        object: Some("app.orders".into()),
                        index: Some("ix_orders_status".into()),
                        holders: vec![culprit_model::plan::LockHolder { process: "p1".into(), mode: Some("S".into()) }],
                        waiters: vec![culprit_model::plan::LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                    },
                ],
            ),
        ] {
            culprit_model::deadlock::classify_in(engine.spec(), &mut dl);
            for fix in dl.fixes {
                if let Some(sql) = fix.sql {
                    advice_samples.push(sql);
                }
            }
        }

        // Table DDL reconstruction (including generated columns, defaults, PK, FK, unique, and filtered indexes).
        let mut ddl_snap = snapshot(fixture_name);
        let table: culprit_core::TableStat = serde_json::from_value(serde_json::json!({
            "schema": "app",
            "name": "r42a_roundtrip",
            "has_primary_key": true
        }))
        .unwrap();
        ddl_snap.tables.push(table);
        ddl_snap.columns.extend([
            culprit_model::catalog::ColumnInfo {
                schema: "app".into(),
                table: "r42a_roundtrip".into(),
                name: "id".into(),
                ordinal: 1,
                data_type: "bigint".into(),
                nullable: false,
                default: None,
                generated: true,
            },
            culprit_model::catalog::ColumnInfo {
                schema: "app".into(),
                table: "r42a_roundtrip".into(),
                name: "seq_id".into(),
                ordinal: 2,
                data_type: "bigint".into(),
                nullable: false,
                default: Some("nextval('app.r42a_seq')".into()),
                generated: true,
            },
            culprit_model::catalog::ColumnInfo {
                schema: "app".into(),
                table: "r42a_roundtrip".into(),
                name: "total".into(),
                ordinal: 3,
                data_type: "numeric".into(),
                nullable: true,
                default: Some("price * qty".into()),
                generated: true,
            },
            culprit_model::catalog::ColumnInfo {
                schema: "app".into(),
                table: "r42a_roundtrip".into(),
                name: "status".into(),
                ordinal: 4,
                data_type: "text".into(),
                nullable: true,
                default: Some("'open'".into()),
                generated: false,
            },
        ]);
        let pk_index = {
            let mut derived_index = ddl_index("app", "r42a_roundtrip", "pk_r42a", "id");
            derived_index.base.is_primary_key = true;
            derived_index.base.is_unique = true;
            derived_index
        };
        let ix_status = {
            let mut derived_index = ddl_index("app", "r42a_roundtrip", "ix_r42a_status", "status DESC");
            derived_index.base.include = vec!["total".into()];
            derived_index.base.filter = Some("status = 'open'".into());
            derived_index
        };
        ddl_snap.indexes.extend([pk_index, ix_status]);
        ddl_snap.foreign_keys.push(culprit_model::catalog::ForeignKey {
            schema: "app".into(),
            table: "r42a_roundtrip".into(),
            name: "fk_r42a_parent".into(),
            columns: vec!["seq_id".into()],
            ref_schema: "app".into(),
            ref_table: "parent".into(),
            ref_columns: vec!["id".into()],
            delete_rule: None,
        });
        for ddl in culprit_core::dialect::snapshot_table_ddls_for(
            &ddl_snap,
            culprit_model::engine_access::EngineAccess::admitted(engine),
        ) {
            for item in ddl.items {
                if let Some(culprit_model::SuggestedSql::Advice(sql)) = item.sql {
                    advice_samples.push(sql);
                }
            }
        }

        assert!(!advice_samples.is_empty(), "{engine_id}: expected at least one advice sample");

        // Round-trip all samples (plus redacted in-place copies) inside an owner-consistent Report.
        let mut report = analyze(snapshot(fixture_name));
        let mut suggested_items: Vec<culprit_model::SuggestedSql> = Vec::new();
        for sql in &advice_samples {
            suggested_items.push(culprit_model::SuggestedSql::advice(sql.clone()));
            let scrubbed = sql.redact(culprit_model::AdviceDisclosure::Redacted, dialect, grammar).unwrap();
            suggested_items.push(culprit_model::SuggestedSql::advice(scrubbed));
        }
        report.summary.table_ddls.push(table_ddl_with_items(suggested_items.clone()));

        let wire = serde_json::to_value(&report).unwrap();
        let decoded: Report = serde_json::from_value(wire).unwrap_or_else(|e| {
            panic!("{engine_id}: valid builder advice failed to round-trip through Report wire JSON: {e}")
        });
        let decoded_items: Vec<_> =
            decoded.summary.table_ddls.last().unwrap().items.iter().filter_map(|i| i.sql.clone()).collect();
        assert_eq!(decoded_items, suggested_items, "{engine_id}: round-tripped AdviceSql mismatch");
        for sql in &decoded_items {
            assert!(
                culprit_model::present_suggested(sql, culprit_model::AdviceDisclosure::Granted, dialect, grammar)
                    .is_ok(),
                "{engine_id}: granted render failed after round-trip"
            );
            assert!(
                culprit_model::present_suggested(sql, culprit_model::AdviceDisclosure::Redacted, dialect, grammar)
                    .is_ok(),
                "{engine_id}: redacted render failed after round-trip"
            );
        }
    }
}

#[test]
fn table_ddl_refuses_legacy_text_serializes_empty_items_and_redacts_notes() {
    use culprit_model::catalog::{TableDdl, TableDdlItem};
    use culprit_model::i18n::Message;

    let roster = culprit_portable_roster::builtin_roster();
    let pg = roster.require(&EngineId::from_static("postgres")).unwrap();

    // Legacy wire JSON carrying a free-text `text` field must be refused with a typed error
    // without echoing the canary SQL or database name.
    for legacy in [
        r#"{"schema":"dbo","table":"orders","original":false,"text":"CREATE TABLE secret_db.dbo.orders (x TEXT DEFAULT 'CANARY_DDL_TEXT_SECRET')"}"#,
        r#"{"schema":"dbo","table":"orders","original":false,"text":"CREATE TABLE secret_db.dbo.orders (x TEXT DEFAULT 'CANARY_DDL_TEXT_SECRET')","items":[]}"#,
        r#"{"schema":"dbo","table":"orders","original":false,"text":"","items":[]}"#,
    ] {
        let err = serde_json::from_str::<TableDdl>(legacy)
            .expect_err("legacy TableDdl carrying a `text` field must be refused");
        let msg = err.to_string();
        assert!(!msg.contains("CANARY_DDL_TEXT_SECRET"), "error echoed canary: {msg}");
        assert!(!msg.contains("secret_db"), "error echoed database canary: {msg}");
    }

    // Empty `items` serializes as an empty typed list with no free-text `text` key in wire or presented JSON.
    let empty_ddl = TableDdl::from_items("public", "orders", false, Vec::new());
    let wire = serde_json::to_value(&empty_ddl).unwrap();
    assert!(wire.get("text").is_none(), "wire TableDdl must not emit a `text` field: {wire}");
    assert_eq!(wire.get("items"), Some(&serde_json::json!([])), "wire TableDdl must emit empty `items` array: {wire}");

    for disclosure in [culprit_model::AdviceDisclosure::Granted, culprit_model::AdviceDisclosure::Redacted] {
        let presented = culprit_model::present_json_for_engine(&empty_ddl, pg, &roster, disclosure).unwrap();
        assert!(presented.get("text").is_none(), "presented TableDdl must not emit a `text` field: {presented}");
        assert_eq!(
            presented.get("items"),
            Some(&serde_json::json!([])),
            "presented TableDdl must emit empty `items` array: {presented}"
        );
    }

    // Unscoped presentation must fail closed even when `items` is empty.
    assert!(
        culprit_model::present_json_for_owners(&empty_ddl, &roster, culprit_model::AdviceDisclosure::Redacted,)
            .is_err(),
        "unscoped TableDdl presentation must fail closed"
    );

    // TableDdlItem.note must not leak at AdviceDisclosure::Redacted on either `render_text` or `present_json_for_engine`.
    let noted = TableDdl::from_items(
        "public",
        "orders",
        false,
        vec![
            TableDdlItem::sql(culprit_model::SuggestedSql::engine_statement(
                "CREATE TABLE public.orders (note TEXT DEFAULT 'CANARY_DDL_SQL_SECRET')",
            )),
            TableDdlItem::note(Message::from("CANARY_DDL_NOTE_SECRET")),
        ],
    );
    let granted_text = noted.render_text(culprit_model::AdviceDisclosure::Granted, pg.dialect(), pg.grammar()).unwrap();
    assert!(granted_text.contains("CANARY_DDL_NOTE_SECRET"));
    assert!(granted_text.contains("CANARY_DDL_SQL_SECRET"));

    let redacted_text =
        noted.render_text(culprit_model::AdviceDisclosure::Redacted, pg.dialect(), pg.grammar()).unwrap();
    assert!(!redacted_text.contains("CANARY_DDL_NOTE_SECRET"), "redacted render_text leaked note: {redacted_text}");
    assert!(!redacted_text.contains("CANARY_DDL_SQL_SECRET"), "redacted render_text leaked sql: {redacted_text}");

    let presented_redacted =
        culprit_model::present_json_for_engine(&noted, pg, &roster, culprit_model::AdviceDisclosure::Redacted).unwrap();
    let presented_str = serde_json::to_string(&presented_redacted).unwrap();
    assert!(
        !presented_str.contains("CANARY_DDL_NOTE_SECRET"),
        "redacted presented TableDdl JSON leaked note: {presented_str}"
    );
    assert!(
        !presented_str.contains("CANARY_DDL_SQL_SECRET"),
        "redacted presented TableDdl JSON leaked sql: {presented_str}"
    );
    assert!(presented_redacted.get("text").is_none(), "presented TableDdl must not emit `text`: {presented_redacted}");
}

#[test]
fn a_live_an_imported_and_a_stored_deadlock_name_their_database_and_hide_literals() {
    use culprit_model::deadlock::{DeadlockFixKind, DeadlockPattern, DeadlockProcess};

    let roster = culprit_portable_roster::builtin_roster();
    let mssql = roster.require(&EngineId::from_static("mssql")).unwrap();

    let canary_live = "canary_live_deadlock_db";
    let key_lookup_xdl = format!(
        r#"<deadlock-list><deadlock victim="p1">
         <process-list>
          <process id="p1" spid="61" lockMode="S" isolationlevel="read committed (2)" currentdbname="{canary_live}" loginname="app" hostname="web-1" clientapp="api" logused="0">
           <executionStack><frame procname="adhoc" line="1">SELECT id FROM dbo.customers WHERE email = 'secret'</frame></executionStack>
          </process>
          <process id="p2" spid="64" lockMode="X" isolationlevel="read committed (2)" currentdbname="{canary_live}" loginname="app" hostname="worker-2" clientapp="billing" logused="1240">
           <executionStack><frame procname="adhoc" line="1">UPDATE dbo.customers SET email = 'secret2' WHERE id = 1</frame></executionStack>
          </process>
         </process-list>
         <resource-list>
          <keylock hobtid="1" dbid="5" objectname="{canary_live}.dbo.customers" indexname="ix_customers_email" id="lock1" mode="X">
           <owner-list><owner id="p2" mode="X"/></owner-list>
           <waiter-list><waiter id="p1" mode="S" requestType="wait"/></waiter-list>
          </keylock>
          <keylock hobtid="2" dbid="5" objectname="{canary_live}.dbo.customers" indexname="PK_customers" id="lock2" mode="S">
           <owner-list><owner id="p1" mode="S"/></owner-list>
           <waiter-list><waiter id="p2" mode="X" requestType="wait"/></waiter-list>
          </keylock>
         </resource-list>
        </deadlock></deadlock-list>"#
    );

    // 1. Live deadlock redaction path (`deadlock::redact_in`).
    let mut live_graph = culprit_mssql_portable::plan::deadlocks::parse_deadlock_xml(&key_lookup_xdl, "system_health")
        .unwrap()
        .remove(0);
    culprit_model::deadlock::redact_in(&mut live_graph, mssql.spec());
    assert!(live_graph.processes.iter().all(|p| p.database.as_deref() == Some(canary_live)));
    let live_rcsi = live_graph
        .fixes
        .iter()
        .find(|f| f.kind == Some(DeadlockFixKind::ReadCommittedSnapshot))
        .expect("live deadlock keeps RCSI fix");
    let expected_rcsi = row_versioning(canary_live);
    assert_eq!(
        live_rcsi
            .sql
            .as_ref()
            .unwrap()
            .render(culprit_model::AdviceDisclosure::Granted, mssql.dialect(), mssql.grammar())
            .unwrap(),
        expected_rcsi
    );

    // 2. XE XML import path via culprit_plans::events::parse_in (reaches WASM, Tauri, and CLI logs).
    let canary_xml = "canary_xe_xml_plan_db";
    let xe_xml = format!(
        r#"<events><event name="xml_deadlock_report" package="sqlserver" timestamp="2026-10-25T03:30:00Z"><data name="xml_report"><value>{}</value></data></event></events>"#,
        key_lookup_xdl.replace(canary_live, canary_xml)
    );
    let scope = culprit_plans::PlanScope {
        registrations: culprit_portable_roster::PLAN_REGISTRATIONS,
        admission: Some(&roster),
    };
    let batch = culprit_plans::events::parse_in(
        "xml",
        xe_xml.as_bytes(),
        &culprit_model::plan::NativeLogLimits::portable_events(),
        scope,
    )
    .unwrap();
    let batch_presented =
        culprit_model::present_json_for_engine(&batch, mssql, &roster, culprit_model::AdviceDisclosure::Granted)
            .unwrap();
    let batch_json = serde_json::to_string(&batch_presented).unwrap();
    assert!(
        batch_json.contains(&row_versioning(canary_xml)),
        "an imported deadlock names its database in the fix: {batch_json}"
    );

    // 3. A stored deadlock names who took part too.
    let canary_event = "canary_deadlock_event_db";
    let mut event = culprit_protocol::DeadlockEvent {
        position: culprit_model::plan::digest(b"pos"),
        file_id: culprit_model::plan::digest(b"file"),
        file_offset: "1".into(),
        graph_ordinal: 0,
        at: "2026-10-25T03:30:00Z".into(),
        processes: vec![DeadlockProcess {
            id: "p1".into(),
            statement: Some("SELECT 'secret'".into()),
            database: Some(canary_event.into()),
            login: Some("sa".into()),
            ..Default::default()
        }],
        resources: vec![],
        pattern: DeadlockPattern::Cycle,
    };
    event.redact_in(mssql.spec());
    let process = &event.processes[0];
    assert_eq!((process.database.as_deref(), process.login.as_deref()), (Some(canary_event), Some("sa")));
    assert_eq!(process.statement.as_deref(), Some("SELECT '?'"));
}

#[test]
fn sql_disclosure_for_owner_and_redacted_always_pair_same_owner_dialect_and_grammar() {
    use culprit_model::{
        AdviceRelation, NewIndexSpec, Online, Properties,
        disclosure::{QueryAccess, SqlDisclosure},
        plan::{NodeKind, PlanFacts, PlanKind, PlanNode, PlanNodeFacts, PlanNodeNames, PortablePlan},
    };
    use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};

    struct GrantAll;
    impl QueryAccess for GrantAll {
        fn allows_original_sql(&self, _owner: &culprit_model::EngineId) -> bool {
            true
        }
    }

    let roster = culprit_portable_roster::builtin_roster();
    let pg = roster.require(&POSTGRES).unwrap();
    let mssql = roster.require(&MSSQL).unwrap();

    let mssql_index = mssql
        .dialect()
        .create_index_advice(&NewIndexSpec {
            target: AdviceRelation::Qualified { schema: "dbo", table: "orders" },
            unique: false,
            name: "idx_orders_customer",
            keys: culprit_model::AdviceIndexKeys::Catalog(&["customer_id".into()]),
            include: &[],
            filter: None,
            online: Online::No,
            parts: &[],
        })
        .expect("mssql creates index advice");
    let mssql_stats = mssql
        .dialect()
        .refresh_statistics_advice(AdviceRelation::Parts(&["canary_mssql_db", "dbo", "orders"]))
        .expect("mssql creates refresh statistics advice");
    let pg_index = pg
        .dialect()
        .create_index_advice(&NewIndexSpec {
            target: AdviceRelation::Qualified { schema: "public", table: "orders" },
            unique: false,
            name: "idx_orders_customer",
            keys: culprit_model::AdviceIndexKeys::Catalog(&["customer_id".into()]),
            include: &[],
            filter: None,
            online: Online::No,
            parts: &[],
        })
        .expect("postgres creates index advice");

    // 1. Switching owner from Postgres to MSSQL (from both granted and redacted disclosures) must
    // drop the Postgres grant AND switch BOTH dialect and grammar to MSSQL.
    for pg_policy in [SqlDisclosure::at_publication(pg, &GrantAll), SqlDisclosure::redacted(pg)] {
        let switched = pg_policy.for_owner(mssql);
        assert!(!switched.allows_original(), "for_owner across engines must drop original grant");
        let rendered_index = switched.present_advice(&mssql_index).unwrap();
        assert!(
            rendered_index.contains("[dbo].[orders]") && !rendered_index.contains("\"dbo\""),
            "for_owner must quote with the target owner's dialect, got: {rendered_index}"
        );
        assert_eq!(
            switched.present_advice(&mssql_stats).unwrap(),
            "UPDATE STATISTICS [canary_mssql_db].[dbo].[orders];"
        );
    }

    // 2. Redacted disclosure constructed via SqlDisclosure::redacted must carry the owner's dialect
    // and never silently drop advice SQL.
    let pg_redacted = SqlDisclosure::redacted(pg);
    let rendered_pg = pg_redacted.present_advice(&pg_index).unwrap();
    assert!(
        rendered_pg.contains("CREATE INDEX") && rendered_pg.contains("orders"),
        "SqlDisclosure::redacted must render advice SQL for its owner, got: {rendered_pg}"
    );

    // 3. Access to one engine's statements says nothing about a plan of another engine.
    let mssql_plan = culprit_portable_roster::BuiltinPlan::from_parts(
        PortablePlan {
            engine: mssql.id(),
            kind: PlanKind::Estimated,
            statement: Some("SELECT 'secret' FROM [dbo].[orders]".into()),
            total_cost: 1.0,
            root: PlanNode {
                id: 0,
                names: PlanNodeNames::default(),
                op: "TableScan".into(),
                kind: NodeKind::Scan,
                detail: None,
                object: None,
                index: None,
                seek_predicate: None,
                predicate: None,
                est_rows: 1.0,
                est_executions: 1.0,
                act_rows: None,
                act_executions: None,
                rows_read: None,
                table_rows: None,
                subtree_cost: 1.0,
                self_cost: 1.0,
                act_time_ms: None,
                runtime: None,
                warnings: Vec::new(),
                props: Properties::default(),
                facts: PlanNodeFacts::default(),
                children: Vec::new(),
            },
            warnings: Vec::new(),
            index_hints: Vec::new(),
            props: Properties::default(),
            facts: PlanFacts::default(),
            raw: None,
            insights: None,
            view: None,
        },
        None,
    )
    .unwrap();
    let pg_granted = SqlDisclosure::at_publication(pg, &GrantAll);
    let view = culprit_portable_roster::PlanView::resolve(&mssql_plan, &roster).unwrap();
    let shown = culprit_workspace::presentation::records::plan(view, &Default::default(), pg_granted).unwrap();
    assert_eq!(shown["statement"], "SELECT '?' FROM [dbo].[orders]");
}

#[test]
fn present_json_for_owners_presents_classified_deadlocks_with_zero_or_multiple_owners_and_refuses_unadmitted() {
    use culprit_core::WindowTelemetry;
    use culprit_model::deadlock::{Deadlock, DeadlockProcess, DeadlockResource, LockHolder};
    use culprit_model::{AdviceDisclosure, EngineId, EngineOwners};
    use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};

    let roster = culprit_portable_roster::builtin_roster();
    let mssql = roster.require(&MSSQL).unwrap();
    let pg = roster.require(&POSTGRES).unwrap();

    let expected_rcsi = row_versioning("canary_window_db");
    let mut dl = Deadlock::new(
        "system_health",
        Some("2026-10-25T03:30:00Z".into()),
        vec![
            DeadlockProcess {
                id: "p1".into(),
                session: Some("61".into()),
                victim: true,
                statement: Some("SELECT id FROM dbo.orders WHERE note = N'CANARY_WINDOW_VAL'".into()),
                procedure: Some("canary_window_db.dbo.sp_win".into()),
                login: Some("canary_window_login".into()),
                database: Some("canary_window_db".into()),
                ..Default::default()
            },
            DeadlockProcess {
                id: "p2".into(),
                session: Some("64".into()),
                victim: false,
                database: Some("canary_window_db".into()),
                ..Default::default()
            },
        ],
        vec![
            DeadlockResource {
                id: "r1".into(),
                kind: "keylock".into(),
                object: Some("canary_window_db.dbo.orders".into()),
                index: Some("ix_orders_status".into()),
                holders: vec![LockHolder { process: "p1".into(), mode: Some("S".into()) }],
                waiters: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
            },
            DeadlockResource {
                id: "r2".into(),
                kind: "keylock".into(),
                object: Some("canary_window_db.dbo.orders".into()),
                index: Some("PK_orders".into()),
                holders: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "p1".into(), mode: Some("S".into()) }],
            },
        ],
    );
    culprit_model::deadlock::classify_in(mssql.spec(), &mut dl);
    assert!(dl.fixes.iter().any(|f| f.sql.is_some()), "classified MSSQL key-lookup deadlock has RCSI fix SQL");

    // 1. WindowTelemetry with zero other engine-tagged fields (only the classified deadlock).
    // Presenting an unredacted classified deadlock at Redacted level must apply deadlock redaction itself.
    let telemetry = WindowTelemetry { deadlocks: vec![dl.clone()], ..Default::default() };
    let presented_single =
        culprit_model::present_json_for_owners(&telemetry, &roster, AdviceDisclosure::Redacted).unwrap();
    let single_json = serde_json::to_string(&presented_single).unwrap();
    assert!(!single_json.contains("CANARY_WINDOW_VAL") && single_json.contains("canary_window_login"), "{single_json}");
    assert!(
        single_json.contains(&expected_rcsi),
        "window telemetry with classified deadlock must render RCSI SQL as string ({expected_rcsi}): {single_json}"
    );
    for fix in presented_single["deadlocks"][0]["fixes"].as_array().unwrap() {
        if let Some(sql) = fix.get("sql")
            && !sql.is_null()
        {
            assert!(sql.is_string(), "presented deadlock fix.sql must be a string, got: {sql}");
        }
    }

    // 2. Multi-owner container (Postgres + MSSQL): 2+ owners must still present the classified MSSQL deadlock.
    #[derive(serde::Serialize, EngineOwners)]
    #[engine_owners(api = culprit_model)]
    struct MultiOwnerWindow {
        other_engine: EngineId,
        telemetry: WindowTelemetry,
    }
    let multi = MultiOwnerWindow { other_engine: POSTGRES, telemetry: telemetry.clone() };
    let presented_multi = culprit_model::present_json_for_owners(&multi, &roster, AdviceDisclosure::Redacted).unwrap();
    let multi_json = serde_json::to_string(&presented_multi).unwrap();
    assert!(!multi_json.contains("CANARY_WINDOW_VAL") && multi_json.contains("canary_window_login"), "{multi_json}");
    assert!(
        multi_json.contains(&expected_rcsi),
        "multi-owner window must render MSSQL deadlock fix SQL as string ({expected_rcsi}): {multi_json}"
    );

    // 3. Roster omitting MSSQL must refuse both present_json_for_owners and present_json_for_engine (fail closed).
    let pg_only = culprit_portable_roster::builtin_subset(&[POSTGRES]).unwrap();
    assert!(
        culprit_model::present_json_for_owners(&telemetry, &pg_only, AdviceDisclosure::Redacted).is_err(),
        "present_json_for_owners must refuse unadmitted deadlock engine"
    );
    assert!(
        culprit_model::present_json_for_engine(&telemetry, pg, &pg_only, AdviceDisclosure::Granted).is_err(),
        "present_json_for_engine must refuse foreign classified deadlock instead of rendering under enclosing engine"
    );
}

#[test]
fn a_shared_deadlock_keeps_its_names_and_hides_literals_and_malformed_names() {
    use culprit_model::deadlock::{DeadlockResource, LockHolder};
    use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES};

    let roster = culprit_portable_roster::builtin_roster();
    let mysql = roster.require(&MYSQL).unwrap();
    let mssql = roster.require(&MSSQL).unwrap();
    let pg = roster.require(&POSTGRES).unwrap();

    // 1. MySQL
    let mut mysql_dl = Deadlock::new(
        "InnoDB status",
        Some("2026-10-25T03:30:00Z".into()),
        vec![
            DeadlockProcess {
                id: "1".into(),
                session: Some("101".into()),
                victim: true,
                statement: Some("UPDATE orders SET total = 99 WHERE note = 'CANARY_MYSQL_VAL'".into()),
                procedure: Some("canary_mysql_db.sp_checkout".into()),
                login: Some("app".into()),
                host: Some("web-1".into()),
                database: Some("canary_mysql_db".into()),
                ..Default::default()
            },
            DeadlockProcess {
                id: "2".into(),
                session: Some("102".into()),
                victim: false,
                statement: Some("UPDATE customers SET name = 'CANARY_MYSQL_VAL2' WHERE id = 7".into()),
                procedure: Some("`canary_mysql_db`.`sp_billing`".into()),
                database: Some("canary_mysql_db".into()),
                ..Default::default()
            },
        ],
        vec![
            DeadlockResource {
                id: "r1".into(),
                kind: "RECORD".into(),
                object: Some("canary_mysql_db.orders".into()),
                index: Some("PRIMARY".into()),
                holders: vec![LockHolder { process: "1".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "2".into(), mode: Some("X".into()) }],
            },
            DeadlockResource {
                id: "r2".into(),
                kind: "RECORD".into(),
                object: Some("canary_mysql_db.customers".into()),
                index: Some("PRIMARY".into()),
                holders: vec![LockHolder { process: "2".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "1".into(), mode: Some("X".into()) }],
            },
        ],
    );
    culprit_model::deadlock::classify_in(mysql.spec(), &mut mysql_dl);
    culprit_model::deadlock::redact_in(&mut mysql_dl, mysql.spec());
    assert_eq!(mysql_dl.resources[0].object.as_deref(), Some("canary_mysql_db.orders"));
    assert_eq!(mysql_dl.resources[1].object.as_deref(), Some("canary_mysql_db.customers"));
    assert_eq!(mysql_dl.processes[0].procedure.as_deref(), Some("canary_mysql_db.sp_checkout"));
    assert_eq!(mysql_dl.processes[1].procedure.as_deref(), Some("`canary_mysql_db`.`sp_billing`"));
    assert_eq!(mysql_dl.objects, vec!["canary_mysql_db.customers", "canary_mysql_db.orders"]);
    let mysql_once = mysql_dl.clone();
    culprit_model::deadlock::redact_in(&mut mysql_dl, mysql.spec());
    assert_eq!(mysql_dl, mysql_once, "MySQL redacted deadlock must be idempotent on pass 2");
    let mysql_wire = serde_json::to_string(&mysql_dl).unwrap();
    assert!(!mysql_wire.contains("CANARY_MYSQL_VAL"), "MySQL redacted deadlock leaked value canary: {mysql_wire}");
    assert!(
        mysql_dl.headline.contains("canary_mysql_db.orders") && mysql_dl.headline.contains("canary_mysql_db.customers")
    );
    assert!(
        mysql_dl.explanation.contains("canary_mysql_db.orders")
            && mysql_dl.explanation.contains("canary_mysql_db.customers")
    );
    assert!(
        mysql_dl
            .fixes
            .iter()
            .any(|f| f.detail.contains("canary_mysql_db.orders") && f.detail.contains("canary_mysql_db.customers"))
    );

    // 2. SQL Server, with a linked server in front.
    let mut mssql_dl = Deadlock::new(
        "system_health",
        Some("2026-10-25T03:30:00Z".into()),
        vec![
            DeadlockProcess {
                id: "p1".into(),
                session: Some("61".into()),
                victim: true,
                statement: Some("SELECT id FROM dbo.orders WHERE note = N'CANARY_MS_VAL'".into()),
                procedure: Some("canary_mssql_db.dbo.sp_secret".into()),
                database: Some("canary_mssql_db".into()),
                ..Default::default()
            },
            DeadlockProcess {
                id: "p2".into(),
                session: Some("64".into()),
                victim: false,
                statement: Some("UPDATE dbo.orders SET total = 1 WHERE id = 2".into()),
                procedure: Some("[srv_canary].[canary_mssql_db].[dbo].[sp_other]".into()),
                database: Some("canary_mssql_db".into()),
                ..Default::default()
            },
        ],
        vec![
            DeadlockResource {
                id: "l1".into(),
                kind: "keylock".into(),
                object: Some("canary_mssql_db.dbo.orders".into()),
                index: Some("ix_orders_status".into()),
                holders: vec![LockHolder { process: "p1".into(), mode: Some("S".into()) }],
                waiters: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
            },
            DeadlockResource {
                id: "l2".into(),
                kind: "keylock".into(),
                object: Some("srv_canary.canary_mssql_db.dbo.customers".into()),
                index: Some("PK_customers".into()),
                holders: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "p1".into(), mode: Some("S".into()) }],
            },
        ],
    );
    culprit_model::deadlock::classify_in(mssql.spec(), &mut mssql_dl);
    culprit_model::deadlock::redact_in(&mut mssql_dl, mssql.spec());
    assert_eq!(mssql_dl.resources[0].object.as_deref(), Some("canary_mssql_db.dbo.orders"));
    assert_eq!(mssql_dl.resources[1].object.as_deref(), Some("srv_canary.canary_mssql_db.dbo.customers"));
    assert_eq!(mssql_dl.processes[0].procedure.as_deref(), Some("canary_mssql_db.dbo.sp_secret"));
    assert_eq!(mssql_dl.processes[1].procedure.as_deref(), Some("[srv_canary].[canary_mssql_db].[dbo].[sp_other]"));
    assert_eq!(mssql_dl.objects, vec!["canary_mssql_db.dbo.orders", "srv_canary.canary_mssql_db.dbo.customers"]);
    let mssql_once = mssql_dl.clone();
    culprit_model::deadlock::redact_in(&mut mssql_dl, mssql.spec());
    assert_eq!(mssql_dl, mssql_once, "MSSQL redacted deadlock must be idempotent on pass 2");
    let mssql_wire = serde_json::to_string(&mssql_dl).unwrap();
    assert!(!mssql_wire.contains("CANARY_MS_VAL"), "MSSQL redacted deadlock leaked value canary: {mssql_wire}");

    // 2b. PostgreSQL
    let mut pg_dl = Deadlock::new(
        "postgres log",
        Some("2026-10-25T03:30:00Z".into()),
        vec![
            DeadlockProcess {
                id: "p1".into(),
                session: Some("539".into()),
                victim: true,
                statement: Some("UPDATE canary_pg_db.public.orders SET status = 'CANARY_PG_VAL' WHERE id = 1".into()),
                procedure: Some("canary_pg_db.public.fn_checkout".into()),
                database: Some("canary_pg_db".into()),
                ..Default::default()
            },
            DeadlockProcess {
                id: "p2".into(),
                session: Some("545".into()),
                victim: false,
                statement: Some("UPDATE canary_pg_db.public.customers SET note = 'CANARY_PG_VAL2' WHERE id = 2".into()),
                procedure: Some("\"canary_pg_db\".\"public\".\"fn_billing\"".into()),
                database: Some("canary_pg_db".into()),
                ..Default::default()
            },
        ],
        vec![
            DeadlockResource {
                id: "r1".into(),
                kind: "tuple".into(),
                object: Some("canary_pg_db.public.orders".into()),
                index: Some("canary_pg_db.public.ix_orders_status".into()),
                holders: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
            },
            DeadlockResource {
                id: "r2".into(),
                kind: "tuple".into(),
                object: Some("canary_pg_db.public.customers".into()),
                index: None,
                holders: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
            },
        ],
    );
    culprit_model::deadlock::classify_in(pg.spec(), &mut pg_dl);
    culprit_model::deadlock::redact_in(&mut pg_dl, pg.spec());
    assert_eq!(pg_dl.resources[0].object.as_deref(), Some("canary_pg_db.public.orders"));
    assert_eq!(pg_dl.resources[0].index.as_deref(), Some("canary_pg_db.public.ix_orders_status"));
    assert_eq!(pg_dl.resources[1].object.as_deref(), Some("canary_pg_db.public.customers"));
    assert_eq!(pg_dl.processes[0].procedure.as_deref(), Some("canary_pg_db.public.fn_checkout"));
    assert_eq!(pg_dl.processes[1].procedure.as_deref(), Some("\"canary_pg_db\".\"public\".\"fn_billing\""));
    assert!(pg_dl.processes.iter().all(|p| p.database.as_deref() == Some("canary_pg_db")));
    assert_eq!(pg_dl.objects, vec!["canary_pg_db.public.customers", "canary_pg_db.public.orders"]);
    let pg_once = pg_dl.clone();
    culprit_model::deadlock::redact_in(&mut pg_dl, pg.spec());
    assert_eq!(pg_dl, pg_once, "Postgres redacted deadlock must be idempotent on pass 2");
    let pg_wire = serde_json::to_string(&pg_dl).unwrap();
    assert!(!pg_wire.contains("CANARY_PG_VAL"), "Postgres redacted deadlock leaked value canary: {pg_wire}");

    // 3. Malformed / empty-component / multi-token identifiers must be withheld completely.
    let mut bad_dl = Deadlock::new(
        "system_health",
        None,
        vec![
            DeadlockProcess {
                id: "p1".into(),
                session: Some("1".into()),
                victim: true,
                procedure: Some("canary_malformed..".into()),
                ..Default::default()
            },
            DeadlockProcess {
                id: "p2".into(),
                session: Some("2".into()),
                victim: false,
                procedure: Some("canary_sql; DROP TABLE x".into()),
                ..Default::default()
            },
        ],
        vec![
            DeadlockResource {
                id: "r1".into(),
                kind: "keylock".into(),
                object: Some("canary_malformed..'orders'".into()),
                index: Some("ix; canary_idx_inject".into()),
                holders: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
            },
            DeadlockResource {
                id: "r2".into(),
                kind: "keylock".into(),
                object: Some("canary_trailing.".into()),
                index: None,
                holders: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
            },
        ],
    );
    culprit_model::deadlock::classify_in(mssql.spec(), &mut bad_dl);
    culprit_model::deadlock::redact_in(&mut bad_dl, mssql.spec());
    assert!(bad_dl.resources.iter().all(|r| r.object.is_none() && r.index.is_none()));
    assert!(bad_dl.processes.iter().all(|p| p.procedure.is_none()));
    assert!(bad_dl.objects.is_empty());
    let bad_wire = serde_json::to_string(&bad_dl).unwrap();
    for canary in ["canary_malformed", "canary_trailing", "canary_sql", "canary_idx_inject"] {
        assert!(!bad_wire.contains(canary), "malformed deadlock identifier leaked `{canary}`: {bad_wire}");
    }

    // 4. OppositeOrder `who_ran_what` story (resources with no table name) must redact statement literals inside prose.
    let mut story_dl = Deadlock::new(
        "postgres log",
        None,
        vec![
            DeadlockProcess {
                id: "p1".into(),
                session: Some("539".into()),
                victim: true,
                statement: Some("UPDATE canary_db_s.public.c SET n='CANARY_STORY_SECRET_A'".into()),
                ..Default::default()
            },
            DeadlockProcess {
                id: "p2".into(),
                session: Some("545".into()),
                victim: false,
                statement: Some("UPDATE canary_db_s.public.o SET n='CANARY_STORY_SECRET_B'".into()),
                ..Default::default()
            },
        ],
        vec![
            DeadlockResource {
                id: "r1".into(),
                kind: "transaction".into(),
                object: None,
                index: None,
                holders: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
            },
            DeadlockResource {
                id: "r2".into(),
                kind: "transaction".into(),
                object: None,
                index: None,
                holders: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
            },
        ],
    );
    culprit_model::deadlock::classify_in(pg.spec(), &mut story_dl);
    assert!(story_dl.explanation.contains("CANARY_STORY_SECRET_A"));
    culprit_model::deadlock::redact_in(&mut story_dl, pg.spec());
    let story_once = story_dl.clone();
    culprit_model::deadlock::redact_in(&mut story_dl, pg.spec());
    assert_eq!(story_dl, story_once, "who_ran_what story redaction must be idempotent on pass 2");
    let story_wire = serde_json::to_string(&story_dl).unwrap();
    assert!(!story_wire.contains("CANARY_STORY_SECRET_A"), "story leaked A: {story_wire}");
    assert!(!story_wire.contains("CANARY_STORY_SECRET_B"), "story leaked B: {story_wire}");

    // 5. A stored deadlock follows the same rule.
    let mut event = culprit_protocol::DeadlockEvent {
        position: culprit_model::plan::digest(b"pos-h2"),
        file_id: culprit_model::plan::digest(b"file-h2"),
        file_offset: "1".into(),
        graph_ordinal: 0,
        at: "2026-10-25T03:30:00Z".into(),
        processes: vec![DeadlockProcess {
            id: "p1".into(),
            statement: Some("SELECT 'secret'".into()),
            procedure: Some("canary_ev_db.dbo.sp_ev".into()),
            database: Some("canary_ev_db".into()),
            ..Default::default()
        }],
        resources: vec![DeadlockResource {
            id: "r1".into(),
            kind: "keylock".into(),
            object: Some("canary_ev_db.dbo.orders".into()),
            index: Some("PK_orders".into()),
            holders: vec![],
            waiters: vec![],
        }],
        pattern: DeadlockPattern::Cycle,
    };
    event.redact_in(mssql.spec());
    assert_eq!(event.resources[0].object.as_deref(), Some("canary_ev_db.dbo.orders"));
    assert_eq!(event.processes[0].procedure.as_deref(), Some("canary_ev_db.dbo.sp_ev"));
    assert_eq!(event.processes[0].database.as_deref(), Some("canary_ev_db"));
    let event_once = event.clone();
    event.redact_in(mssql.spec());
    assert_eq!(event, event_once, "MSSQL DeadlockEvent redaction must be idempotent on pass 2");

    let mut mysql_event = culprit_protocol::DeadlockEvent {
        position: culprit_model::plan::digest(b"pos-mysql-h2"),
        file_id: culprit_model::plan::digest(b"file-mysql-h2"),
        file_offset: "1".into(),
        graph_ordinal: 0,
        at: "2026-10-25T03:30:00Z".into(),
        processes: vec![DeadlockProcess {
            id: "1".into(),
            statement: Some("UPDATE orders SET note = 'CANARY_MYSQL_EV_VAL'".into()),
            procedure: Some("canary_mysql_ev_db.sp_ev".into()),
            database: Some("canary_mysql_ev_db".into()),
            ..Default::default()
        }],
        resources: vec![DeadlockResource {
            id: "r1".into(),
            kind: "RECORD".into(),
            object: Some("canary_mysql_ev_db.orders".into()),
            index: Some("PRIMARY".into()),
            holders: vec![],
            waiters: vec![],
        }],
        pattern: DeadlockPattern::Cycle,
    };
    mysql_event.redact_in(mysql.spec());
    assert_eq!(mysql_event.resources[0].object.as_deref(), Some("canary_mysql_ev_db.orders"));
    assert_eq!(mysql_event.processes[0].procedure.as_deref(), Some("canary_mysql_ev_db.sp_ev"));
    assert_eq!(mysql_event.processes[0].database.as_deref(), Some("canary_mysql_ev_db"));
    let mysql_event_once = mysql_event.clone();
    mysql_event.redact_in(mysql.spec());
    assert_eq!(mysql_event, mysql_event_once, "MySQL DeadlockEvent redaction must be idempotent on pass 2");
    let mysql_event_wire = serde_json::to_string(&mysql_event).unwrap();
    assert!(
        !mysql_event_wire.contains("CANARY_MYSQL_EV_VAL"),
        "MySQL DeadlockEvent leaked val canary: {mysql_event_wire}"
    );
}

#[test]
fn deadlock_redaction_does_not_classify_and_is_idempotent_across_every_fix_kind() {
    use culprit_model::AdviceDisclosure;
    use culprit_model::deadlock::{DeadlockFixKind, DeadlockResource, LockHolder};
    use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES};
    use std::collections::BTreeSet;

    let roster = culprit_portable_roster::builtin_roster();
    let mssql = roster.require(&MSSQL).unwrap();
    let mysql = roster.require(&MYSQL).unwrap();
    let pg = roster.require(&POSTGRES).unwrap();

    let mut seen_fix_kinds = BTreeSet::new();
    let mut check_idempotent = |label: &str, engine: culprit_model::Engine, mut dl: Deadlock| {
        culprit_model::deadlock::classify_in(engine.spec(), &mut dl);
        for fix in &dl.fixes {
            if let Some(kind) = fix.kind {
                seen_fix_kinds.insert(format!("{kind:?}"));
            }
        }
        culprit_model::deadlock::redact_in(&mut dl, engine.spec());
        let once = dl.clone();
        culprit_model::deadlock::redact_in(&mut dl, engine.spec());
        assert_eq!(dl, once, "{label}: second redact_in pass must equal first pass");
        once
    };

    // 1. MSSQL KeyLookup (SkipLookup + ReadCommittedSnapshot with SQL + Retry).
    let mssql_kl = check_idempotent(
        "mssql key-lookup",
        mssql,
        Deadlock::new(
            "system_health",
            Some("2026-10-25T03:30:00Z".into()),
            vec![
                DeadlockProcess {
                    id: "p1".into(),
                    session: Some("61".into()),
                    victim: true,
                    statement: Some("SELECT id FROM dbo.orders WHERE status = 'open'".into()),
                    database: Some("canary_idempotent_db".into()),
                    ..Default::default()
                },
                DeadlockProcess {
                    id: "p2".into(),
                    session: Some("64".into()),
                    victim: false,
                    statement: Some("UPDATE dbo.orders SET status = 'paid' WHERE id = 1".into()),
                    database: Some("canary_idempotent_db".into()),
                    ..Default::default()
                },
            ],
            vec![
                DeadlockResource {
                    id: "l1".into(),
                    kind: "keylock".into(),
                    object: Some("canary_idempotent_db.dbo.orders".into()),
                    index: Some("ix_orders_status".into()),
                    holders: vec![LockHolder { process: "p1".into(), mode: Some("S".into()) }],
                    waiters: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                },
                DeadlockResource {
                    id: "l2".into(),
                    kind: "keylock".into(),
                    object: Some("canary_idempotent_db.dbo.orders".into()),
                    index: Some("PK_orders".into()),
                    holders: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                    waiters: vec![LockHolder { process: "p1".into(), mode: Some("S".into()) }],
                },
            ],
        ),
    );
    let rcsi = mssql_kl
        .fixes
        .iter()
        .find(|f| f.kind == Some(DeadlockFixKind::ReadCommittedSnapshot))
        .expect("MSSQL key-lookup keeps RCSI fix");
    let expected_rcsi = row_versioning("canary_idempotent_db");
    assert_eq!(
        rcsi.sql
            .as_ref()
            .expect("RCSI SQL must survive repeated redaction")
            .render(AdviceDisclosure::Granted, mssql.dialect(), mssql.grammar())
            .unwrap(),
        expected_rcsi
    );

    // 2. MySQL KeyLookup (PrimaryKey + Retry).
    check_idempotent(
        "mysql key-lookup",
        mysql,
        Deadlock::new(
            "InnoDB status",
            None,
            vec![
                DeadlockProcess { id: "1".into(), session: Some("10".into()), victim: true, ..Default::default() },
                DeadlockProcess { id: "2".into(), session: Some("11".into()), victim: false, ..Default::default() },
            ],
            vec![
                DeadlockResource {
                    id: "l1".into(),
                    kind: "RECORD".into(),
                    object: Some("canary_db.orders".into()),
                    index: Some("idx_status".into()),
                    holders: vec![LockHolder { process: "1".into(), mode: Some("S".into()) }],
                    waiters: vec![LockHolder { process: "2".into(), mode: Some("X".into()) }],
                },
                DeadlockResource {
                    id: "l2".into(),
                    kind: "RECORD".into(),
                    object: Some("canary_db.orders".into()),
                    index: Some("PRIMARY".into()),
                    holders: vec![LockHolder { process: "2".into(), mode: Some("X".into()) }],
                    waiters: vec![LockHolder { process: "1".into(), mode: Some("S".into()) }],
                },
            ],
        ),
    );

    // 3. MSSQL & MySQL LockConversion (WriteLock with SQL + Retry).
    for (label, engine, object) in
        [("mssql lock-conversion", mssql, "canary_db.dbo.orders"), ("mysql lock-conversion", mysql, "canary_db.orders")]
    {
        let converted = check_idempotent(
            label,
            engine,
            Deadlock::new(
                "test",
                None,
                vec![
                    DeadlockProcess { id: "p1".into(), session: Some("1".into()), victim: true, ..Default::default() },
                    DeadlockProcess { id: "p2".into(), session: Some("2".into()), victim: false, ..Default::default() },
                ],
                vec![DeadlockResource {
                    id: "l1".into(),
                    kind: "keylock".into(),
                    object: Some(object.into()),
                    index: Some("PK_orders".into()),
                    holders: vec![
                        LockHolder { process: "p1".into(), mode: Some("S".into()) },
                        LockHolder { process: "p2".into(), mode: Some("S".into()) },
                    ],
                    waiters: vec![
                        LockHolder { process: "p1".into(), mode: Some("X".into()) },
                        LockHolder { process: "p2".into(), mode: Some("X".into()) },
                    ],
                }],
            ),
        );
        let write_lock = converted
            .fixes
            .iter()
            .find(|f| f.kind == Some(DeadlockFixKind::WriteLock))
            .expect("lock conversion produces WriteLock fix");
        assert!(write_lock.sql.is_some(), "{label}: WriteLock SQL must survive repeated redaction");
    }

    // 4. OppositeOrder (SameOrder + ShortTransactions + Retry) — both table story and SQL story.
    check_idempotent(
        "postgres opposite-order story",
        pg,
        Deadlock::new(
            "postgres log",
            None,
            vec![
                DeadlockProcess {
                    id: "p1".into(),
                    session: Some("539".into()),
                    victim: true,
                    statement: Some("UPDATE customers SET name = 'secret_a' WHERE id = 1".into()),
                    ..Default::default()
                },
                DeadlockProcess {
                    id: "p2".into(),
                    session: Some("545".into()),
                    victim: false,
                    statement: Some("UPDATE orders SET note = 'secret_b' WHERE id = 2".into()),
                    ..Default::default()
                },
            ],
            vec![
                DeadlockResource {
                    id: "r1".into(),
                    kind: "transaction".into(),
                    object: None,
                    index: None,
                    holders: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
                    waiters: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                },
                DeadlockResource {
                    id: "r2".into(),
                    kind: "transaction".into(),
                    object: None,
                    index: None,
                    holders: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                    waiters: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
                },
            ],
        ),
    );

    // 5. MSSQL LockEscalation (FewerRows + Retry).
    check_idempotent(
        "mssql lock-escalation",
        mssql,
        Deadlock::new(
            "system_health",
            None,
            vec![
                DeadlockProcess { id: "p1".into(), session: Some("1".into()), victim: true, ..Default::default() },
                DeadlockProcess { id: "p2".into(), session: Some("2".into()), victim: false, ..Default::default() },
            ],
            vec![DeadlockResource {
                id: "t1".into(),
                kind: "objectlock".into(),
                object: Some("canary_db.dbo.orders".into()),
                index: None,
                holders: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "p2".into(), mode: Some("S".into()) }],
            }],
        ),
    );

    // 6. MSSQL Parallelism (ParallelPlan).
    check_idempotent(
        "mssql parallelism",
        mssql,
        Deadlock::new(
            "system_health",
            None,
            vec![
                DeadlockProcess { id: "p1".into(), session: Some("77".into()), victim: true, ..Default::default() },
                DeadlockProcess { id: "p2".into(), session: Some("77".into()), victim: false, ..Default::default() },
            ],
            vec![DeadlockResource {
                id: "e1".into(),
                kind: "exchangeEvent".into(),
                object: None,
                index: None,
                holders: vec![LockHolder { process: "p1".into(), mode: None }],
                waiters: vec![LockHolder { process: "p2".into(), mode: None }],
            }],
        ),
    );

    // 7. Postgres Cycle (SameOrder + ShortTransactions + Retry).
    check_idempotent(
        "postgres cycle",
        pg,
        Deadlock::new(
            "postgres log",
            None,
            vec![DeadlockProcess { id: "p1".into(), session: Some("9".into()), victim: true, ..Default::default() }],
            vec![DeadlockResource {
                id: "r1".into(),
                kind: "tuple".into(),
                object: Some("canary_db.public.orders".into()),
                index: None,
                holders: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
            }],
        ),
    );

    for expected in [
        DeadlockFixKind::SkipLookup,
        DeadlockFixKind::PrimaryKey,
        DeadlockFixKind::WriteLock,
        DeadlockFixKind::SameOrder,
        DeadlockFixKind::ShortTransactions,
        DeadlockFixKind::FewerRows,
        DeadlockFixKind::ParallelPlan,
        DeadlockFixKind::Retry,
        DeadlockFixKind::ReadCommittedSnapshot,
    ] {
        assert!(seen_fix_kinds.contains(&format!("{expected:?}")), "test must cover DeadlockFixKind::{expected:?}");
    }

    // 8. Redaction must NOT classify: an unclassified Deadlock stays unclassified while still scrubbing its fields.
    let mut unclassified = Deadlock::new(
        "system_health",
        None,
        vec![DeadlockProcess {
            id: "p1".into(),
            session: Some("1".into()),
            victim: true,
            statement: Some("SELECT 'secret'".into()),
            procedure: Some("canary_db.dbo.sp_raw".into()),
            database: Some("canary_db".into()),
            ..Default::default()
        }],
        vec![DeadlockResource {
            id: "r1".into(),
            kind: "keylock".into(),
            object: Some("canary_db.dbo.orders".into()),
            index: Some("PK_orders".into()),
            holders: vec![],
            waiters: vec![],
        }],
    );
    culprit_model::deadlock::redact_in(&mut unclassified, mssql.spec());
    assert!(unclassified.headline.is_empty(), "redact_in must not classify an unclassified deadlock");
    assert!(unclassified.explanation.is_empty(), "redact_in must not classify an unclassified deadlock");
    assert!(unclassified.fixes.is_empty(), "redact_in must not synthesize fixes on redaction");
    assert_eq!(unclassified.processes[0].database.as_deref(), Some("canary_db"));
    assert_eq!(unclassified.processes[0].procedure.as_deref(), Some("canary_db.dbo.sp_raw"));
    assert_eq!(unclassified.resources[0].object.as_deref(), Some("canary_db.dbo.orders"));
}

#[test]
fn deadlock_advice_engine_persists_on_wire_validates_on_read_and_survives_round_trip() {
    use culprit_core::WindowTelemetry;
    use culprit_model::deadlock::{Deadlock, DeadlockProcess, DeadlockResource, LockHolder};
    use culprit_model::{AdviceDisclosure, EngineId, EngineOwners};
    use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};

    let roster = culprit_portable_roster::builtin_roster();
    let pg_only = culprit_portable_roster::builtin_subset(&[POSTGRES]).unwrap();
    let mssql = roster.require(&MSSQL).unwrap();
    let pg = roster.require(&POSTGRES).unwrap();
    let expected_rcsi = row_versioning("canary_rt_db");

    let mut dl = Deadlock::new(
        "system_health",
        Some("2026-10-25T03:30:00Z".into()),
        vec![
            DeadlockProcess {
                id: "p1".into(),
                session: Some("61".into()),
                victim: true,
                statement: Some("SELECT id FROM dbo.orders WHERE note = N'CANARY_RT_VAL'".into()),
                database: Some("canary_rt_db".into()),
                ..Default::default()
            },
            DeadlockProcess {
                id: "p2".into(),
                session: Some("64".into()),
                victim: false,
                database: Some("canary_rt_db".into()),
                ..Default::default()
            },
        ],
        vec![
            DeadlockResource {
                id: "r1".into(),
                kind: "keylock".into(),
                object: Some("canary_rt_db.dbo.orders".into()),
                index: Some("ix_orders_status".into()),
                holders: vec![LockHolder { process: "p1".into(), mode: Some("S".into()) }],
                waiters: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
            },
            DeadlockResource {
                id: "r2".into(),
                kind: "keylock".into(),
                object: Some("canary_rt_db.dbo.orders".into()),
                index: Some("PK_orders".into()),
                holders: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "p1".into(), mode: Some("S".into()) }],
            },
        ],
    );
    culprit_model::deadlock::classify_in(mssql.spec(), &mut dl);

    // 1. Wire JSON persists `advice_engine` and round-trips cleanly inside an admitted roster.
    let wire = serde_json::to_string(&dl).unwrap();
    let wire_val: serde_json::Value = serde_json::from_str(&wire).unwrap();
    assert_eq!(
        wire_val.get("advice_engine").and_then(|v| v.as_str()),
        Some("mssql"),
        "wire Deadlock must persist advice_engine: {wire}"
    );
    let round_tripped: Deadlock =
        culprit_model::with_roster_advice_fragments(&roster, None, || serde_json::from_str(&wire))
            .expect("admitted roster must deserialize wire Deadlock with its own fragments");
    assert_eq!(round_tripped, dl);
    assert_eq!(round_tripped.advice_engine(), Some(&MSSQL));

    // 2. Round-tripped Deadlock works in zero-owner and multi-owner containers at Granted and Redacted.
    #[derive(serde::Serialize, EngineOwners)]
    #[engine_owners(api = culprit_model)]
    struct MultiOwnerWindow {
        other_engine: EngineId,
        telemetry: WindowTelemetry,
    }
    let telemetry = WindowTelemetry { deadlocks: vec![round_tripped.clone()], ..Default::default() };
    let multi = MultiOwnerWindow { other_engine: POSTGRES, telemetry: telemetry.clone() };

    let zero_redacted =
        culprit_model::present_json_for_owners(&telemetry, &roster, AdviceDisclosure::Redacted).unwrap();
    let zero_redacted_json = serde_json::to_string(&zero_redacted).unwrap();
    assert!(!zero_redacted_json.contains("CANARY_RT_VAL"), "redacted round-trip leaked val: {zero_redacted_json}");
    assert!(zero_redacted_json.contains(&expected_rcsi), "missing RCSI SQL: {zero_redacted_json}");

    let multi_granted = culprit_model::present_json_for_owners(&multi, &roster, AdviceDisclosure::Granted).unwrap();
    let multi_granted_json = serde_json::to_string(&multi_granted).unwrap();
    assert!(
        multi_granted_json.contains("[canary_rt_db]"),
        "granted multi-owner round-trip must render database name: {multi_granted_json}"
    );

    // 3. Reversed JSON key order (`fixes` before `advice_engine`) still validates against `advice_engine`.
    let reversed = serde_json::json!({
        "fixes": wire_val["fixes"],
        "id": wire_val["id"],
        "at": wire_val["at"],
        "source": wire_val["source"],
        "processes": wire_val["processes"],
        "resources": wire_val["resources"],
        "pattern": wire_val["pattern"],
        "objects": wire_val["objects"],
        "headline": wire_val["headline"],
        "explanation": wire_val["explanation"],
        "messages": wire_val["messages"],
        "advice_engine": "mssql",
    });
    let reversed_str = serde_json::to_string(&reversed).unwrap();
    let decoded_reversed: Deadlock =
        culprit_model::with_roster_advice_fragments(&roster, None, || serde_json::from_str(&reversed_str))
            .expect("Deadlock deserialize must work when fixes precedes advice_engine");
    assert_eq!(decoded_reversed, dl);

    // 4. Foreign-owner refusal on read AND on presentation (roster omitting MSSQL).
    assert!(
        culprit_model::with_roster_advice_fragments(&pg_only, None, || serde_json::from_str::<Deadlock>(&wire))
            .is_err(),
        "Deadlock with unadmitted advice_engine must be refused on read"
    );
    assert!(
        culprit_model::present_json_for_owners(&multi, &pg_only, AdviceDisclosure::Granted).is_err(),
        "multi-owner container with round-tripped foreign Deadlock must fail closed under pg_only"
    );
    assert!(
        culprit_model::present_json_for_engine(&telemetry, pg, &pg_only, AdviceDisclosure::Granted).is_err(),
        "present_json_for_engine must refuse round-tripped foreign Deadlock"
    );

    // 5. Deadlock carrying advice SQL without `advice_engine` must be refused on read.
    let mut missing_owner = wire_val.clone();
    missing_owner.as_object_mut().unwrap().remove("advice_engine");
    let missing_owner_str = serde_json::to_string(&missing_owner).unwrap();
    assert!(
        culprit_model::with_roster_advice_fragments(&roster, Some(mssql), || {
            serde_json::from_str::<Deadlock>(&missing_owner_str)
        })
        .is_err(),
        "Deadlock carrying advice SQL without advice_engine must be refused on read"
    );

    // 6. Deadlock carrying a foreign engine's fragment or forged product text under `advice_engine: "mssql"`
    // must be refused on read even when both Postgres and MSSQL are admitted.
    for bad_fragment in ["VACUUM ANALYZE ", "SELECT 'forged'"] {
        let mut forged = reversed.clone();
        forged["fixes"] = serde_json::json!([{
            "title": "Fix",
            "detail": "Detail",
            "sql": { "parts": [{ "kind": "product", "text": bad_fragment }] },
            "finding": null,
            "kind": null
        }]);
        let forged_str = serde_json::to_string(&forged).unwrap();
        assert!(
            culprit_model::with_roster_advice_fragments(&roster, Some(pg), || {
                serde_json::from_str::<Deadlock>(&forged_str)
            })
            .is_err(),
            "Deadlock with advice_engine=mssql must refuse non-MSSQL fragment `{bad_fragment}`"
        );
    }
}

#[test]
fn a_deadlocks_story_loses_its_values_in_every_locale_and_unrecorded_prose_is_withheld() {
    use culprit_model::AdviceDisclosure;
    use culprit_model::deadlock::{Deadlock, DeadlockProcess, DeadlockResource, LockHolder};
    use culprit_model::i18n::{LanguageContext, languages};
    use culprit_portable_roster::engine_ids::POSTGRES;
    use std::collections::BTreeSet;

    let roster = culprit_portable_roster::builtin_roster();
    let pg = roster.require(&POSTGRES).unwrap();

    let all_locales = languages();
    let codes: BTreeSet<&str> = all_locales.iter().map(|lang| lang.code.as_str()).collect();
    for required in ["en", "de", "es", "fr", "ja", "ko", "pt-BR", "ru", "zh-Hans"] {
        assert!(codes.contains(required), "expected shipped locale `{required}` in languages(): {codes:?}");
    }

    let make_opposite_order = |stmt_a: &str, stmt_b: &str| {
        Deadlock::new(
            "postgres log",
            Some("2026-10-25T03:30:00Z".into()),
            vec![
                DeadlockProcess {
                    id: "p1".into(),
                    session: Some("539".into()),
                    victim: true,
                    statement: Some(stmt_a.into()),
                    database: Some("sales".into()),
                    ..Default::default()
                },
                DeadlockProcess {
                    id: "p2".into(),
                    session: Some("545".into()),
                    victim: false,
                    statement: Some(stmt_b.into()),
                    database: Some("sales".into()),
                    ..Default::default()
                },
            ],
            vec![
                DeadlockResource {
                    id: "r1".into(),
                    kind: "transaction".into(),
                    object: None,
                    index: None,
                    holders: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
                    waiters: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                },
                DeadlockResource {
                    id: "r2".into(),
                    kind: "transaction".into(),
                    object: None,
                    index: None,
                    holders: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                    waiters: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
                },
            ],
        )
    };

    // 1. Every shipped locale: clipped AND unclipped embedded closing-quote statements, numbers,
    // hex literals and block comments in BOTH clips, plus pass-2 exact byte idempotence.
    let cases: &[(&str, &str, &str, &[&str])] = &[
        (
            "clipped-embedded-closing-quote",
            "SELECT 'x\u{201D} CANARY_CLIP_A_999_SECRET_CUSTOMER_DATA_1234567890_PAD'",
            "UPDATE sales.public.orders SET v = 'y\u{201D}\u{00BB}\u{300D}\u{201C} CANARY_CLIP_B_888_PAD_9876543210'",
            &["CANARY_CLIP_A", "1234567890", "CANARY_CLIP_B", "9876543210"],
        ),
        (
            "unclipped-embedded-closing-quote-and-literals",
            "SELECT 'x\u{201D}\u{00BB}\u{300D}\u{201C} CANARY_A' /* CMT */ WHERE ssn = 987654321",
            "UPDATE orders SET v = 'y\u{201D}' WHERE pin = 0xDEADBEEF",
            &["CANARY_A", "CMT", "987654321", "DEADBEEF"],
        ),
    ];

    for lang in &all_locales {
        let ctx = LanguageContext::new(&lang.code);
        ctx.run(|| {
            for &(case_name, stmt_a, stmt_b, canaries) in cases {
                let mut dl = make_opposite_order(stmt_a, stmt_b);
                culprit_model::deadlock::classify_in(pg.spec(), &mut dl);
                culprit_model::deadlock::redact_in(&mut dl, pg.spec());
                let once_bytes = serde_json::to_vec(&dl).unwrap();
                let once_json = String::from_utf8(once_bytes.clone()).unwrap();
                assert_eq!(once_json.contains("sales.public.orders"), stmt_b.contains("sales.public.orders"));
                for canary in canaries {
                    assert!(
                        !once_json.contains(canary),
                        "locale `{}` case `{case_name}` leaked `{canary}`: {once_json}",
                        lang.code
                    );
                }
                assert!(
                    dl.explanation != culprit_model::REDACTED_PLACEHOLDER && dl.explanation.contains("SELECT"),
                    "locale `{}` case `{case_name}` must keep localized story with redacted SQL: {}",
                    lang.code,
                    dl.explanation
                );

                // Second redaction pass must yield the exact same bytes.
                culprit_model::deadlock::redact_in(&mut dl, pg.spec());
                let twice_bytes = serde_json::to_vec(&dl).unwrap();
                assert_eq!(
                    twice_bytes, once_bytes,
                    "locale `{}` case `{case_name}` second redaction pass changed serialized bytes",
                    lang.code
                );
            }
        });
    }

    // 2. Recorded message persists on wire, round-trips cleanly, and tampered prose mismatching its
    // recorded message is refused on read.
    let mut classified = make_opposite_order(
        "SELECT 'x\u{201D} CANARY_RT_A' FROM canary_rt_db.public.orders",
        "UPDATE orders SET x = 42 WHERE y = 'CANARY_RT_B'",
    );
    culprit_model::deadlock::classify_in(pg.spec(), &mut classified);
    let wire_val = serde_json::to_value(&classified).unwrap();
    assert!(
        wire_val.get("messages").is_some(),
        "classified Deadlock must record structured messages on the wire: {wire_val}"
    );
    let round_tripped: Deadlock =
        culprit_model::with_roster_advice_fragments(&roster, None, || serde_json::from_value(wire_val.clone()))
            .expect("classified Deadlock with recorded messages must round-trip");
    assert_eq!(round_tripped, classified);

    for tampered_field in ["headline", "explanation"] {
        let mut tampered = wire_val.clone();
        tampered[tampered_field] = serde_json::Value::String("CANARY_FORGED_PROSE".into());
        assert!(
            culprit_model::with_roster_advice_fragments(&roster, None, || {
                serde_json::from_value::<Deadlock>(tampered)
            })
            .is_err(),
            "Deadlock with tampered `{tampered_field}` mismatching its recorded message must be refused on read"
        );
    }
    for tampered_fix_field in ["title", "detail"] {
        let mut tampered = wire_val.clone();
        tampered["fixes"][0][tampered_fix_field] = serde_json::Value::String("CANARY_FORGED_FIX".into());
        assert!(
            culprit_model::with_roster_advice_fragments(&roster, None, || {
                serde_json::from_value::<Deadlock>(tampered)
            })
            .is_err(),
            "Deadlock with tampered `fixes[0].{tampered_fix_field}` mismatching its recorded message must be refused on read"
        );
    }

    // 2b. Deadlock statements route through the one SQL entry only (R48b-H3): no blind dot-stripper
    // may corrupt `alias.column` on 1-part-keep engines or `schema.table.column` on 2-part-keep engines.
    let mysql = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
    let mut mysql_alias_dl = make_opposite_order(
        "SELECT o.id FROM orders o WHERE o.status = 'CANARY_ALIAS_A'",
        "UPDATE orders o SET o.note = 'CANARY_ALIAS_B' WHERE o.id = 7",
    );
    culprit_model::deadlock::classify_in(mysql.spec(), &mut mysql_alias_dl);
    culprit_model::deadlock::redact_in(&mut mysql_alias_dl, mysql.spec());
    assert!(
        mysql_alias_dl.processes[0].statement.as_deref().is_some_and(|s| s.contains("o.id") && s.contains("o.status")),
        "MySQL deadlock statement must keep alias.column intact: {:?}",
        mysql_alias_dl.processes[0].statement
    );
    assert!(
        mysql_alias_dl.explanation.contains("o.id") && !mysql_alias_dl.explanation.contains("….id"),
        "MySQL deadlock story must not corrupt alias.column into `….id`: {}",
        mysql_alias_dl.explanation
    );
    assert!(!serde_json::to_string(&mysql_alias_dl).unwrap().contains("CANARY_ALIAS_"));

    let mut pg_col_dl = make_opposite_order(
        "SELECT public.orders.id FROM public.orders WHERE note = 'CANARY_COL_A'",
        "UPDATE public.orders SET public.orders.note = 'CANARY_COL_B'",
    );
    culprit_model::deadlock::classify_in(pg.spec(), &mut pg_col_dl);
    culprit_model::deadlock::redact_in(&mut pg_col_dl, pg.spec());
    assert!(
        pg_col_dl.processes[0].statement.as_deref().is_some_and(|s| s.contains("public.orders.id")),
        "PostgreSQL deadlock statement must keep schema.table.column intact: {:?}",
        pg_col_dl.processes[0].statement
    );
    assert!(
        pg_col_dl.explanation.contains("public.orders.id") && !pg_col_dl.explanation.contains("….orders.id"),
        "PostgreSQL deadlock story must not corrupt schema.table.column into `….orders.id`: {}",
        pg_col_dl.explanation
    );
    assert!(!serde_json::to_string(&pg_col_dl).unwrap().contains("CANARY_COL_"));

    // 3. A deadlock arriving with rendered prose and NO recorded message must be withheld whole
    // (`"…"`) at redacted level (both `redact_in` and `present_json_for_engine(..., Redacted)`).
    let unrecorded_wire = serde_json::json!({
        "id": "unrecorded-1",
        "at": "2026-10-25T03:30:00Z",
        "source": "postgres log",
        "processes": [],
        "resources": [],
        "pattern": "opposite-order",
        "objects": [],
        "headline": "CANARY_UNRECORDED_HEADLINE",
        "explanation": "Session 1 was running \u{201C}SELECT 'x\u{201D} CANARY_UNRECORDED_EXFIL'\u{201D}",
        "fixes": [{
            "title": "CANARY_UNRECORDED_FIX_TITLE",
            "detail": "CANARY_UNRECORDED_FIX_DETAIL",
            "sql": null,
            "finding": null,
            "kind": null
        }]
    });
    let mut unrecorded: Deadlock = serde_json::from_value(unrecorded_wire).unwrap();
    let presented =
        culprit_model::present_json_for_engine(&unrecorded, pg, &roster, AdviceDisclosure::Redacted).unwrap();
    assert_eq!(presented["headline"], serde_json::json!(culprit_model::REDACTED_PLACEHOLDER));
    assert_eq!(presented["explanation"], serde_json::json!(culprit_model::REDACTED_PLACEHOLDER));
    assert_eq!(presented["fixes"][0]["title"], serde_json::json!(culprit_model::REDACTED_PLACEHOLDER));
    assert_eq!(presented["fixes"][0]["detail"], serde_json::json!(culprit_model::REDACTED_PLACEHOLDER));
    let presented_str = serde_json::to_string(&presented).unwrap();
    for canary in [
        "CANARY_UNRECORDED_HEADLINE",
        "CANARY_UNRECORDED_EXFIL",
        "CANARY_UNRECORDED_FIX_TITLE",
        "CANARY_UNRECORDED_FIX_DETAIL",
    ] {
        assert!(
            !presented_str.contains(canary),
            "redacted presentation leaked unrecorded prose `{canary}`: {presented_str}"
        );
    }

    culprit_model::deadlock::redact_in(&mut unrecorded, pg.spec());
    assert_eq!(unrecorded.headline, culprit_model::REDACTED_PLACEHOLDER);
    assert_eq!(unrecorded.explanation, culprit_model::REDACTED_PLACEHOLDER);
    assert_eq!(unrecorded.fixes[0].title, culprit_model::REDACTED_PLACEHOLDER);
    assert_eq!(unrecorded.fixes[0].detail, culprit_model::REDACTED_PLACEHOLDER);
    let once_unrec = serde_json::to_vec(&unrecorded).unwrap();
    culprit_model::deadlock::redact_in(&mut unrecorded, pg.spec());
    assert_eq!(serde_json::to_vec(&unrecorded).unwrap(), once_unrec);
}

#[test]
fn deadlock_pinned_engine_refuses_foreign_owner_under_roster_and_redacted_presentation_fails_closed_on_advice_error() {
    use culprit_core::{Report, Snapshot};
    use culprit_model::deadlock::{Deadlock, DeadlockProcess, DeadlockReport, DeadlockResource, LockHolder};
    use culprit_model::{AdviceDisclosure, AdviceIdentifierQuote, AdviceSql, MeasurementScope};
    use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};

    let roster = culprit_portable_roster::builtin_roster();
    let mssql_only = culprit_portable_roster::builtin_subset(&[MSSQL]).unwrap();
    let mssql = roster.require(&MSSQL).unwrap();
    let pg = roster.require(&POSTGRES).unwrap();

    let mut mssql_dl = Deadlock::new(
        "system_health",
        Some("2026-10-25T03:30:00Z".into()),
        vec![
            DeadlockProcess {
                id: "p1".into(),
                session: Some("61".into()),
                victim: true,
                database: Some("canary_r48a_db".into()),
                ..Default::default()
            },
            DeadlockProcess {
                id: "p2".into(),
                session: Some("64".into()),
                victim: false,
                database: Some("canary_r48a_db".into()),
                ..Default::default()
            },
        ],
        vec![
            DeadlockResource {
                id: "r1".into(),
                kind: "keylock".into(),
                object: Some("dbo.orders".into()),
                index: Some("ix_orders_status".into()),
                holders: vec![LockHolder { process: "p1".into(), mode: Some("S".into()) }],
                waiters: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
            },
            DeadlockResource {
                id: "r2".into(),
                kind: "keylock".into(),
                object: Some("dbo.orders".into()),
                index: Some("PK_orders".into()),
                holders: vec![LockHolder { process: "p2".into(), mode: Some("X".into()) }],
                waiters: vec![LockHolder { process: "p1".into(), mode: Some("S".into()) }],
            },
        ],
    );
    culprit_model::deadlock::classify_in(mssql.spec(), &mut mssql_dl);
    let mssql_wire = serde_json::to_string(&mssql_dl).unwrap();

    // 1. R48a-H1: Single-engine container (Report, Snapshot, or nested with_engine_advice_fragments)
    // must refuse a foreign deadlock advice_engine even when a roster admitting both engines is active.
    let mut pg_report = analyze(snapshot("postgres-demo.json"));
    pg_report.snapshot.deadlocks = Some(DeadlockReport {
        scope: Some(MeasurementScope::Database),
        deadlocks: vec![mssql_dl.clone()],
        source: "pg_log".into(),
        since_hours: 24.0,
        ..Default::default()
    });
    let pg_report_val = serde_json::to_value(&pg_report).unwrap();
    let pg_snap_val = serde_json::to_value(&pg_report.snapshot).unwrap();

    for (label, active_roster) in [("full_roster", &roster), ("mssql_only", &mssql_only)] {
        assert!(
            culprit_model::with_roster_advice_fragments(active_roster, None, || {
                serde_json::from_value::<Report>(pg_report_val.clone())
            })
            .is_err(),
            "PostgreSQL Report carrying MSSQL deadlock must be refused under {label}"
        );
        assert!(
            culprit_model::with_roster_advice_fragments(active_roster, None, || {
                serde_json::from_value::<Snapshot>(pg_snap_val.clone())
            })
            .is_err(),
            "PostgreSQL Snapshot carrying MSSQL deadlock must be refused under {label}"
        );
        assert!(
            culprit_model::with_roster_advice_fragments(active_roster, None, || {
                culprit_model::with_engine_advice_fragments(pg, || serde_json::from_str::<Deadlock>(&mssql_wire))
            })
            .is_err(),
            "nested with_engine_advice_fragments(pg) must refuse MSSQL deadlock under {label}"
        );
    }

    // Positive multi-owner roster control (cf321ca60 clause 6): with_roster_advice_fragments with
    // a default engine still accepts another roster-admitted owner when no single-engine container pins it.
    let multi_owner_ok: Deadlock =
        culprit_model::with_roster_advice_fragments(&roster, Some(pg), || serde_json::from_str(&mssql_wire))
            .expect("multi-owner roster scope must still accept an admitted engine's deadlock");
    assert_eq!(multi_owner_ok, mssql_dl);

    // 2. R48a-M2: Redacted presentation must propagate AdviceSql::redact errors (fail closed)
    // identically to Granted presentation, never silently emitting `"sql": null` or leaking SQL text.
    let mut bad_ident_sql = AdviceSql::builder();
    bad_ident_sql
        .fragment(culprit_mssql_portable::advice_fragments::ALTER_DATABASE)
        .identifier("bad\0CANARY_ERR_IDENT", AdviceIdentifierQuote::Strict)
        .fragment(culprit_mssql_portable::advice_fragments::SET_RCSI_WITH_ROLLBACK);
    let mut bad_ident_dl = mssql_dl.clone();
    bad_ident_dl.fixes.iter_mut().find(|f| f.sql.is_some()).unwrap().sql = Some(bad_ident_sql.build());

    let foreign_frag_sql =
        AdviceSql::from_fragment(culprit_postgres_portable::advice_fragments::DROP_INDEX_CONCURRENTLY);
    let mut foreign_frag_dl = mssql_dl.clone();
    foreign_frag_dl.fixes.iter_mut().find(|f| f.sql.is_some()).unwrap().sql = Some(foreign_frag_sql);

    for (case_name, bad_dl) in [("malformed_identifier", &bad_ident_dl), ("foreign_fragment", &foreign_frag_dl)] {
        for disclosure in [AdviceDisclosure::Granted, AdviceDisclosure::Redacted] {
            let err_engine = culprit_model::present_json_for_engine(bad_dl, mssql, &roster, disclosure)
                .expect_err(&format!("{case_name} must fail closed in present_json_for_engine at {disclosure:?}"));
            let err_owners = culprit_model::present_json_for_owners(bad_dl, &roster, disclosure)
                .expect_err(&format!("{case_name} must fail closed in present_json_for_owners at {disclosure:?}"));
            for err in [err_engine, err_owners] {
                let debug = format!("{err:?}");
                for forbidden in ["CANARY_ERR_IDENT", "DROP INDEX CONCURRENTLY", "ALTER DATABASE"] {
                    assert!(
                        !err.message.contains(forbidden) && !debug.contains(forbidden),
                        "{case_name} at {disclosure:?} leaked `{forbidden}` in error: {debug}"
                    );
                }
            }
        }
    }
}

#[test]
fn each_engine_shares_the_whole_names_in_the_sql_it_suggests() {
    use culprit_model::{AdviceDisclosure, AdviceIndexKeys, AdviceRelation, NewIndexSpec, Online, SuggestedSql};
    use culprit_portable_roster::engine_ids::CLICKHOUSE;

    let roster = culprit_portable_roster::builtin_roster();
    for (engine_id, schema, fixture_name) in [
        (engine_ids::POSTGRES, "public", "postgres-demo.json"),
        (engine_ids::YUGABYTE, "public", "yugabyte-demo.json"),
        (engine_ids::MSSQL, "dbo", "mssql-demo.json"),
        (engine_ids::MYSQL, "shop", "mysql-demo.json"),
        (CLICKHOUSE, "shop", "clickhouse-demo.json"),
        (engine_ids::SQLITE, "shop", "sqlite-demo.json"),
    ] {
        let engine = roster.require(&engine_id).unwrap();
        let (dialect, grammar) = (engine.dialect(), engine.grammar());
        let relations = [
            AdviceRelation::Qualified { schema, table: "orders" },
            AdviceRelation::Parts(&["crm", schema, "orders"]),
            AdviceRelation::Parts(&["srv", "crm", schema, "orders"]),
        ];
        let mut suggested = vec![dialect.drop_index_advice(schema, "orders", "ix_orders_status").unwrap()];
        for target in relations {
            let index = dialect.create_index_advice(&NewIndexSpec {
                target,
                unique: false,
                name: "ix_orders_status",
                keys: AdviceIndexKeys::Catalog(&["status".into()]),
                include: &[],
                filter: None,
                online: Online::No,
                parts: &[],
            });
            let statistics = dialect.refresh_statistics_advice(target);
            assert_eq!((index.is_none(), statistics.is_none()), (engine_id == CLICKHOUSE, engine_id == CLICKHOUSE));
            suggested.extend(index.into_iter().chain(statistics));
        }
        if dialect.advice_syntax().and_then(|syntax| syntax.ddl).is_some() {
            // A default can hold a value, and an index can filter by one.
            let mut demo = snapshot(fixture_name);
            demo.indexes.clear();
            demo.columns.iter_mut().for_each(|column| column.default = None);
            demo.columns[0].data_type = "enum('new','paid')".into();
            let ddls = culprit_core::dialect::snapshot_table_ddls_for(
                &demo,
                culprit_model::engine_access::EngineAccess::admitted(engine),
            );
            let before = suggested.len();
            suggested.extend(ddls.into_iter().flat_map(|ddl| ddl.items).filter_map(|item| match item.sql {
                Some(SuggestedSql::Advice(sql)) => Some(sql),
                _ => None,
            }));
            assert!(suggested.len() > before, "{engine_id}: no generated table");
        }
        for sql in suggested {
            let shared = sql.redact(AdviceDisclosure::Redacted, dialect, grammar).unwrap();
            assert_eq!(shared.redact(AdviceDisclosure::Redacted, dialect, grammar).unwrap(), shared, "{engine_id}");
            let named = sql.render(AdviceDisclosure::Granted, dialect, grammar).unwrap();
            assert_eq!(shared.render(AdviceDisclosure::Redacted, dialect, grammar).unwrap(), named, "{engine_id}");
        }
    }
}
