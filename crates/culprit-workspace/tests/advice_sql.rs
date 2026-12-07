//! Item 4 (AdviceSql) failing-first pins and structural regression guards.
//!
//! 1. Source guard ensuring product-generated SQL fields are never typed as `String` or `Option<String>`.
//! 2. Saved/wire format refusal of legacy bare-string advice SQL.
//! 3. Byte-identical granted SQL pins across all six engines before migrating producers.
//! 4. Redacted-level preservation of product SQL/schema names and withholding of sensitive/value/expression canaries.

use culprit_core::{
    Deadlock, DeadlockPattern, DeadlockProcess, EngineId, Report, ResolvedReport, Setting, SnapshotDraft as Snapshot,
    engine_ids,
};
use culprit_model::dialect::{NewIndex, Online};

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

fn set_setting(s: &mut Snapshot, name: &str, value: &str) {
    s.settings.retain(|x| !x.name.eq_ignore_ascii_case(name));
    s.settings.push(Setting { name: name.into(), value: value.into(), default_value: None, scope: "server".into() });
}

fn assert_field_not_string(relative_path: &str, struct_name: &str, field_name: &str) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let path = root.join(relative_path);
    let source = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let struct_marker = format!("pub struct {struct_name}");
    let start = source.find(&struct_marker).unwrap_or_else(|| panic!("missing `{struct_marker}` in {relative_path}"));
    let rest = &source[start..];
    let body_end = rest.find("\n}").unwrap_or(rest.len());
    let body = &rest[..body_end];
    let field_prefix = format!("pub {field_name}:");
    let line = body
        .lines()
        .find(|line| line.trim().starts_with(&field_prefix))
        .unwrap_or_else(|| panic!("missing `{field_prefix}` inside `{struct_marker}` in {relative_path}"));
    let field_type = line.split_once(':').unwrap().1.trim().trim_end_matches(',').trim();
    assert!(
        field_type != "String" && field_type != "Option<String>",
        "{relative_path}: `{struct_name}::{field_name}` must use typed AdviceSql / SuggestedSql, found `{field_type}`"
    );
}

#[test]
fn product_generated_sql_fields_are_never_typed_as_strings() {
    for (path, struct_name, field_name) in [
        ("crates/culprit-model/src/fix.rs", "Fix", "sql"),
        ("crates/culprit-model/src/plan/portable.rs", "PlanInsight", "fix_sql"),
        ("crates/culprit-model/src/catalog.rs", "TableDdlItem", "sql"),
        ("crates/culprit-model/src/plan/deadlock.rs", "DeadlockFix", "sql"),
        ("crates/culprit-model/src/capability.rs", "CapabilityAction", "sql"),
        ("crates/culprit-model/src/policy_values.rs", "SettingChange", "sql"),
        ("crates/culprit-core/src/dashboard.rs", "Tile", "fix_sql"),
        ("crates/culprit-core/src/advice.rs", "IndexCandidate", "sql"),
        ("crates/culprit-core/src/advice.rs", "IndexCleanup", "sql"),
        ("crates/culprit-core/src/advice.rs", "TableAdvice", "sql"),
        ("crates/culprit-core/src/drift.rs", "DriftItem", "sql"),
    ] {
        assert_field_not_string(path, struct_name, field_name);
    }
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
        serde_json::from_str::<culprit_core::Tile>(
            r#"{"key":"statistics","title":"Query statistics","status":"watch","takeaway":"t","detail":null,"metrics":[],"items":[],"fix_sql":"ALTER DATABASE CURRENT SET QUERY_STORE = ON;","next":null}"#
        )
        .is_err(),
        "legacy string Tile.fix_sql must be refused with a typed error"
    );
    assert!(
        serde_json::from_str::<culprit_core::IndexCandidate>(
            r#"{"schema":"public","table":"orders","keys":["a"],"include":[],"source":"plan-scan","reason":"r","sql":"CREATE INDEX ix ON public.orders (a);","widens":null,"queries":[],"requests":[],"db_time_share":null,"lookups":null,"estimated_improvement":null,"table_rows":null,"writes_per_day":null,"write_cost":null,"verify":[],"finding_id":null}"#
        )
        .is_err(),
        "legacy string IndexCandidate.sql must be refused with a typed error"
    );
    assert!(
        serde_json::from_str::<culprit_core::IndexCleanup>(
            r#"{"kind":"unused","schema":"public","table":"orders","index":"ix","keys":["a"],"other":null,"other_keys":[],"size_bytes":null,"reads":null,"writes":null,"reason":"r","sql":"DROP INDEX public.ix;","caveats":[],"finding_id":null}"#
        )
        .is_err(),
        "legacy string IndexCleanup.sql must be refused with a typed error"
    );
    assert!(
        serde_json::from_str::<culprit_core::TableAdvice>(
            r#"{"kind":"scan-heavy","schema":"public","table":"orders","reason":"r","rows":null,"indexes":null,"writes_per_day":null,"full_scans_per_day":null,"rows_scanned_per_day":null,"forwarded_per_day":null,"sql":"ANALYZE public.orders;","queries":[],"finding_id":null}"#
        )
        .is_err(),
        "legacy string TableAdvice.sql must be refused with a typed error"
    );
    assert!(
        serde_json::from_str::<culprit_core::DriftItem>(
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

    let keys = vec!["status".to_string(), "created_at DESC".to_string()];
    let include = vec!["total".to_string()];

    // PostgreSQL
    let pg = owner(&engine_ids::POSTGRES);
    let pg_d = pg.dialect();
    let pg_idx = NewIndex {
        target: &pg_d.qualified(&["public", "orders"]),
        unique: false,
        name: "ix_orders_status",
        keys: &keys,
        include: &include,
        filter: Some("status = 'open'"),
        online: Online::Yes,
    };
    assert_eq!(
        pg_d.create_index(&pg_idx).as_deref(),
        Some(
            "CREATE INDEX CONCURRENTLY ix_orders_status\n    ON public.orders (status, created_at DESC)\n    INCLUDE (total)\n    WHERE status = 'open';"
        )
    );
    assert_eq!(pg_d.drop_index("public", "orders", "ix_old"), "DROP INDEX CONCURRENTLY public.ix_old;");
    assert_eq!(pg_d.refresh_statistics("public.orders").as_deref(), Some("ANALYZE public.orders;"));
    assert_eq!(pg_d.end_session("42").as_deref(), Some("SELECT pg_terminate_backend(42);"));

    // YugabyteDB
    let yb = owner(&engine_ids::YUGABYTE);
    let yb_d = yb.dialect();
    let yb_idx = NewIndex { target: &yb_d.qualified(&["public", "orders"]), ..pg_idx };
    assert_eq!(
        yb_d.create_index(&yb_idx).as_deref(),
        Some(
            "CREATE INDEX ix_orders_status\n    ON public.orders (status ASC, created_at DESC)\n    INCLUDE (total)\n    WHERE status = 'open';"
        )
    );
    assert_eq!(yb_d.drop_index("public", "orders", "ix_old"), "DROP INDEX public.ix_old;");
    assert_eq!(yb_d.refresh_statistics("public.orders").as_deref(), Some("ANALYZE public.orders;"));

    // MySQL
    let my = owner(&engine_ids::MYSQL);
    let my_d = my.dialect();
    let my_idx = NewIndex {
        target: &my_d.qualified(&["shop", "orders"]),
        unique: false,
        name: "ix_orders_status",
        keys: &keys[..1],
        include: &[],
        filter: None,
        online: Online::Yes,
    };
    assert_eq!(
        my_d.create_index(&my_idx).as_deref(),
        Some("CREATE INDEX `ix_orders_status`\n    ON `shop`.`orders` (`status`)\n    ALGORITHM=INPLACE LOCK=NONE;")
    );
    assert_eq!(
        my_d.drop_index("shop", "orders", "ix_old"),
        "ALTER TABLE `shop`.`orders` DROP INDEX `ix_old`, ALGORITHM=INPLACE, LOCK=NONE;"
    );
    assert_eq!(my_d.refresh_statistics("`shop`.`orders`").as_deref(), Some("ANALYZE TABLE `shop`.`orders`;"));
    assert_eq!(my_d.end_session("42").as_deref(), Some("KILL 42;"));

    // SQL Server
    let ms = owner(&engine_ids::MSSQL);
    let ms_d = ms.dialect();
    let ms_idx = NewIndex { target: &ms_d.qualified(&["dbo", "orders"]), ..pg_idx };
    assert_eq!(
        ms_d.create_index(&ms_idx).as_deref(),
        Some(
            "CREATE NONCLUSTERED INDEX [ix_orders_status]\n    ON [dbo].[orders] ([status], [created_at] DESC)\n    INCLUDE ([total])\n    WHERE status = 'open'\n    WITH (ONLINE = ON);"
        )
    );
    assert_eq!(ms_d.drop_index("dbo", "orders", "ix_old"), "DROP INDEX [ix_old] ON [dbo].[orders];");
    assert_eq!(ms_d.refresh_statistics("[dbo].[orders]").as_deref(), Some("UPDATE STATISTICS [dbo].[orders];"));
    assert_eq!(ms_d.end_session("42").as_deref(), Some("KILL 42;"));

    // SQLite
    let sq = owner(&engine_ids::SQLITE);
    let sq_d = sq.dialect();
    let sq_idx = NewIndex {
        target: &sq_d.qualified(&["main", "orders"]),
        unique: false,
        name: "ix_orders_status",
        keys: &keys[..1],
        include: &[],
        filter: Some("status = 'open'"),
        online: Online::No,
    };
    assert_eq!(
        sq_d.create_index(&sq_idx).as_deref(),
        Some(
            "CREATE INDEX IF NOT EXISTS \"main\".\"ix_orders_status\"\n    ON \"orders\" (\"status\")\n    WHERE status = 'open';\n-- SQLite builds an index under the database's write lock: writers wait until it finishes."
        )
    );
    assert_eq!(sq_d.drop_index("main", "orders", "ix_old"), "DROP INDEX IF EXISTS \"main\".\"ix_old\";");
    assert_eq!(sq_d.refresh_statistics("\"main\".\"orders\"").as_deref(), Some("ANALYZE \"main\".\"orders\";"));
    assert_eq!(sq_d.end_session("42"), None);

    // ClickHouse
    let ch = owner(&engine_ids::CLICKHOUSE);
    let ch_d = ch.dialect();
    assert_eq!(ch_d.create_index(&pg_idx), None);
    assert_eq!(ch_d.drop_index("default", "events", "ix_old"), "ALTER TABLE `default`.`events` DROP INDEX `ix_old`;");
    assert_eq!(ch_d.refresh_statistics("`default`.`events`"), None);
    assert_eq!(ch_d.end_session("q-1").as_deref(), Some("KILL QUERY WHERE query_id = 'q-1' SYNC;"));

    // Deadlock RCSI & write-lock hint SQL pins
    let mut dl = Deadlock {
        id: "dl-1".into(),
        at: None,
        source: "system_health".into(),
        processes: vec![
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
        resources: vec![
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
        pattern: DeadlockPattern::Cycle,
        objects: Vec::new(),
        headline: String::new(),
        explanation: String::new(),
        fixes: Vec::new(),
    };
    culprit_model::deadlock::classify_in(ms.spec(), &mut dl);
    let rcsi_fix = dl
        .fixes
        .iter()
        .find(|f| f.kind == Some(culprit_model::plan::DeadlockFixKind::ReadCommittedSnapshot))
        .expect("mssql key-lookup deadlock offers RCSI fix");
    assert_eq!(
        rcsi_fix
            .sql
            .as_ref()
            .map(|sql| culprit_model::present_advice(
                sql,
                culprit_model::AdviceDisclosure::Granted,
                ms.dialect(),
                ms.grammar()
            )
            .unwrap())
            .as_deref(),
        Some("ALTER DATABASE [shop] SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;")
    );
    assert_eq!(
        rcsi_fix
            .sql
            .as_ref()
            .map(|sql| culprit_model::present_advice(
                sql,
                culprit_model::AdviceDisclosure::Redacted,
                ms.dialect(),
                ms.grammar()
            )
            .unwrap())
            .as_deref(),
        Some("ALTER DATABASE [database] SET READ_COMMITTED_SNAPSHOT ON WITH ROLLBACK IMMEDIATE;")
    );
}

#[test]
fn redacted_advice_preserves_product_sql_and_withholds_database_and_value_canaries() {
    // 1. MSSQL config fix naming the database: redacted rendering must preserve product SQL and
    //    replace the database canary with [database].
    let mut ms = snapshot("mssql-demo.json");
    ms.server.database = "canary_mssql_db".into();
    set_setting(&mut ms, "is_read_committed_snapshot_on", "0");
    let ms_report = analyze(ms);
    let rcsi =
        ms_report.findings.iter().find(|f| f.id == "config:read-committed-snapshot").expect("mssql RCSI finding");
    assert_eq!(
        rcsi.fix.as_ref().and_then(|fix| fix.sql.as_deref()),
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
                && f.fix
                    .as_ref()
                    .and_then(|fix| fix.sql.as_deref())
                    .is_some_and(|s| s.contains("READ_COMMITTED_SNAPSHOT"))
        })
        .expect("redacted RCSI finding");
    let rcsi_redacted_sql = rcsi_redacted.fix.as_ref().unwrap().sql.as_deref().unwrap();
    assert_eq!(
        rcsi_redacted_sql, "ALTER DATABASE [database] SET READ_COMMITTED_SNAPSHOT ON WITH NO_WAIT;",
        "redacted RCSI advice must replace database canary with [database] while keeping product SQL"
    );
    assert!(!rcsi_redacted_sql.contains("canary_mssql_db"));

    // 2. MySQL slow_query_log fix carrying a snapshot log_output value: redacted rendering must keep
    //    SET PERSIST product SQL and mask the snapshot-derived value to ?.
    let mut my = snapshot("mysql-demo.json");
    set_setting(&mut my, "log_output", "canary_log_target");
    let my_report = analyze(my);
    let slow_log = my_report.findings.iter().find(|f| f.id == "config:slow_query_log").expect("mysql slow_query_log");
    assert_eq!(
        slow_log.fix.as_ref().and_then(|fix| fix.sql.as_deref()),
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
        .find_map(|f| f.fix.as_ref().and_then(|fix| fix.sql.as_deref()).filter(|s| s.contains("slow_query_log")))
        .expect("redacted slow_query_log SQL");
    assert_eq!(
        slow_redacted_sql,
        "SET PERSIST slow_query_log = 'ON';\nSET PERSIST long_query_time = 1;\nSET PERSIST log_output = ?;"
    );
    assert!(!slow_redacted_sql.contains("CANARY_LOG_TARGET") && !slow_redacted_sql.contains("canary_log_target"));
}

#[test]
fn redacted_wire_report_contains_no_database_or_value_canaries_and_masks_two_part_database_qualifiers() {
    let mut ms = snapshot("mssql-demo.json");
    ms.server.database = "canary_mssql_wire_db".into();
    set_setting(&mut ms, "is_read_committed_snapshot_on", "0");
    let ms_report = analyze(ms);
    let ms_roster = culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap();
    let ms_resolved = ResolvedReport::resolve(&ms_report, &ms_roster).unwrap();
    let ms_redacted = culprit_workspace::presentation::disclosure::report(&ms_resolved).unwrap();
    let ms_wire = serde_json::to_string(&ms_redacted).expect("wire json");
    assert!(
        !ms_wire.contains("canary_mssql_wire_db"),
        "redacted wire report must not retain sensitive database canary in AdviceSql parts"
    );

    let mut my = snapshot("mysql-demo.json");
    set_setting(&mut my, "log_output", "canary_wire_log_target");
    let my_report = analyze(my);
    let my_roster = culprit_portable_roster::builtin_subset(&[engine_ids::MYSQL]).unwrap();
    let my_resolved = ResolvedReport::resolve(&my_report, &my_roster).unwrap();
    let my_redacted = culprit_workspace::presentation::disclosure::report(&my_resolved).unwrap();
    let my_wire = serde_json::to_string(&my_redacted).expect("wire json");
    assert!(
        !my_wire.contains("canary_wire_log_target") && !my_wire.contains("CANARY_WIRE_LOG_TARGET"),
        "redacted wire report must not retain user value canary in AdviceSql parts"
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
            if let Some(text) = ddl.get("text").and_then(|v| v.as_str()) {
                assert!(text.is_empty(), "{}: saved wire TableDdl.text must be empty", rel.display());
            }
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
