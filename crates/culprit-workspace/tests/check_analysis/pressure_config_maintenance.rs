//! False flags in the pressure, configuration and maintenance checks, through the whole pipeline: what each check may
//! claim from the data a scan has, and the refine rules that keep one finding per cause.

use crate::capture_fixtures::mssql_test_ext::SnapshotMssqlTestExt;
use std::sync::Arc;

use culprit_core::{Check, Finding, Pressure, Report, SnapshotDraft as Snapshot, WaitStat};
use culprit_model::catalog::TableStorage;
use culprit_model::{
    Counter, Severity, Unit,
    catalog::{Setting, StatisticsInfo},
    finding::{Actionability, CatalogObjectRef, CheckInfo},
    resources::{CleanupHolder, OpenTransaction, Signal, SignalThresholds, SignalUnit},
    waits::SignalScope,
    workload::StatementTemporaryWork,
};
use culprit_mssql::plan_cache::PlanCacheUse;

fn snapshot(name: &str) -> Snapshot {
    let text =
        std::fs::read_to_string(format!("{}/../../fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).expect("fixture");
    serde_json::from_str(&text).expect("snapshot")
}

fn report_snapshot(name: &str) -> Snapshot {
    let text = std::fs::read_to_string(format!("{}/../../fixtures/{name}.report.json", env!("CARGO_MANIFEST_DIR")))
        .expect("fixture");
    serde_json::from_str::<Report>(&text).expect("report").snapshot
}

fn find<'a>(findings: &'a [Finding], id: &str) -> Option<&'a Finding> {
    findings.iter().find(|f| f.id == id)
}

fn set(s: &mut Snapshot, name: &str, value: &str) {
    s.settings.retain(|x| !x.name.eq_ignore_ascii_case(name));
    s.settings.push(Setting { name: name.into(), value: value.into(), default_value: None, scope: "server".into() });
}

struct MaintenanceExtension(Finding);

impl Check for MaintenanceExtension {
    fn responsible(&self) -> culprit_protocol::derived_diagnosis::responsibility::Responsibility {
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject
    }

    fn info_in(&self, _engines: culprit_model::CheckEngines<'_>) -> CheckInfo {
        CheckInfo {
            id: self.0.check.clone(),
            title: self.0.title.clone(),
            category: self.0.category,
            engines: vec![culprit_portable_roster::engine_ids::POSTGRES],
            requires: vec![],
            description: String::new(),
        }
    }

    fn run_in(
        &self,
        _: &Snapshot,
        _engine: culprit_model::engine_access::EngineAccess,
        _plans: culprit_model::engine_access::CheckPlans<'_>,
    ) -> Vec<Finding> {
        vec![self.0.clone()]
    }
}

fn extension(detector: &str, subject: &str, references: Vec<CatalogObjectRef>, sql: &str) -> Arc<dyn Check> {
    let builtin = culprit_core::analysis::all().into_iter().find(|c| { let roster = culprit_portable_roster::builtin_roster(); c.info_in(culprit_model::CheckEngines::Admitted(&roster)) }.id == detector).unwrap();
    let mut finding = {
        let snapshot: &culprit_core::SnapshotDraft = &report_snapshot("pg-demo");
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        builtin
            .run_in(
                snapshot,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_model::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
    }
    .into_iter()
    .find(|f| f.subject.name == "archive.wide")
    .unwrap();
    finding.check = culprit_model::CheckId::try_from(format!("extension.{detector}")).unwrap();
    finding.id = culprit_model::FindingId::new(&finding.check, subject).unwrap();
    finding.subject.name = subject.into();
    finding.facts.catalog_refs = references;
    // This extension supplies a new statement. No built-in fix action was authorized for it.
    finding.facts.fix_kind = None;
    finding.fix.as_mut().unwrap().sql = Some(culprit_model::SuggestedSql::user_statement(sql));
    Arc::new(MaintenanceExtension(finding))
}

fn table_reference(schema: &str, table: &str) -> CatalogObjectRef {
    CatalogObjectRef::Table { schema: schema.into(), table: table.into() }
}

#[test]
fn maintenance_identity_keeps_a_statistics_owner_absent_from_the_catalog() {
    let mut s = report_snapshot("pg-demo");
    s.tables.retain(|t| t.name == "wide");
    let t = &mut s.tables[0];
    t.schema = "shop".into();
    t.name = "eu.orders".into();
    t.dead_rows = Some(0.0);
    t.modifications_since_analyze = Some(0.0);
    let name = t.qualified();
    let statistics =
        CatalogObjectRef::Statistics { schema: "shop.eu".into(), table: "orders".into(), name: "st".into() };
    let refresh = r#"ANALYZE "shop.eu".orders;"#;
    let vacuum = r#"VACUUM shop."eu.orders";"#;
    let catalog_table = table_reference("shop", "eu.orders");
    for references in [
        vec![statistics.clone()],
        vec![catalog_table.clone(), statistics.clone()],
        vec![statistics.clone(), catalog_table.clone()],
        vec![table_reference("public", "unrelated")],
    ] {
        let report = {
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(
                snapshot,
                &[
                    extension("stale-stats", &name, references, refresh),
                    extension("dead-rows", &name, vec![catalog_table.clone()], vacuum),
                ],
                &roster,
                owner,
            )
            .unwrap()
        };
        let cleanup = find(&report.findings, "extension.dead-rows:shop.eu.orders").unwrap();
        assert_eq!(super::granted_fix(&report.snapshot.server.engine, cleanup).as_deref(), Some(vacuum));
        let stats = find(&report.findings, "extension.stale-stats:shop.eu.orders").unwrap();
        assert_eq!(super::granted_fix(&report.snapshot.server.engine, stats).as_deref(), Some(refresh));
        assert!(!report.refinement.iter().any(|d| d.rule == "dead-rows-carry-statistics"));
    }

    // Both extensions can establish the same owner even when the catalog contains only its namesake.
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(
            snapshot,
            &[
                extension("stale-stats", &name, vec![statistics], refresh),
                extension(
                    "dead-rows",
                    &name,
                    vec![table_reference("shop.eu", "orders")],
                    r#"VACUUM "shop.eu".orders;"#,
                ),
            ],
            &roster,
            owner,
        )
        .unwrap()
    };
    let cleanup = find(&report.findings, "extension.dead-rows:shop.eu.orders").unwrap();
    assert_eq!(
        super::granted_fix(&report.snapshot.server.engine, cleanup).as_deref(),
        Some("VACUUM \"shop.eu\".orders;\nANALYZE \"shop.eu\".orders;")
    );
    assert!(find(&report.findings, "extension.stale-stats:shop.eu.orders").is_none());
}

fn assert_cleanup_absorbs_statistics(references: Vec<CatalogObjectRef>) {
    let mut s = report_snapshot("pg-demo");
    s.tables.iter_mut().find(|t| t.name == "wide").unwrap().dead_rows = Some(0.0);
    let cleanup = extension("dead-rows", "archive.wide", references, "VACUUM archive.wide;");
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[cleanup], &roster, owner).unwrap()
    };
    let merged = find(&report.findings, "extension.dead-rows:archive.wide").unwrap();
    assert_eq!(
        super::granted_fix(&report.snapshot.server.engine, merged).as_deref(),
        Some("VACUUM archive.wide;\nANALYZE archive.wide;")
    );
    assert!(find(&report.findings, "stale-stats:archive.wide").is_none());
}

#[test]
fn maintenance_keeps_a_plugin_statement_and_the_generated_follow_up_separate() {
    use culprit_model::{AdviceDisclosure, StatementSqlSource, SuggestedSql};
    let mut snapshot = report_snapshot("pg-demo");
    snapshot.tables.iter_mut().find(|table| table.name == "wide").unwrap().dead_rows = Some(0.0);
    let submitted = "VACUUM archive.wide; -- CANARY_PLUGIN_NOTE";
    let plugin = extension("dead-rows", "archive.wide", vec![table_reference("archive", "wide")], submitted);
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let report = culprit_core::analysis::analyze_admitted(snapshot, &[plugin], &roster, owner).unwrap();
    let finding = find(&report.findings, "extension.dead-rows:archive.wide").unwrap();
    let sql = finding.fix.as_ref().unwrap().sql.as_ref().unwrap();
    let SuggestedSql::Statement { text, source: StatementSqlSource::User, follow_up: Some(step) } = sql else {
        panic!("Refinement must retain plugin provenance and a typed statistics step");
    };
    assert_eq!(text, submitted);
    let follow_up = "\nANALYZE archive.wide;";
    assert_eq!(step.render(AdviceDisclosure::Granted, owner.dialect(), owner.grammar()).unwrap(), follow_up);
    assert_eq!(super::granted_fix(&report.snapshot.server.engine, finding).unwrap(), format!("{submitted}{follow_up}"));
    let scrubbed = sql.redact(AdviceDisclosure::Redacted, owner.dialect(), owner.grammar()).unwrap();
    assert!(!serde_json::to_string(&scrubbed).unwrap().contains("CANARY_PLUGIN_NOTE"));
    let public = scrubbed.render(AdviceDisclosure::Redacted, owner.dialect(), owner.grammar()).unwrap();
    assert!(!public.contains("CANARY_PLUGIN_NOTE") && public.ends_with(follow_up));

    let decode =
        |wire| culprit_model::with_engine_advice_fragments(owner, || serde_json::from_value::<SuggestedSql>(wire));
    let mut wire = serde_json::to_value(sql).unwrap();
    assert_eq!(&decode(wire.clone()).unwrap(), sql);
    assert!(serde_json::from_value::<SuggestedSql>(wire.clone()).is_err());
    let engine_only = serde_json::json!({"kind":"statement", "source":"engine", "text":"VACUUM archive.wide;"});
    let engine = decode(engine_only.clone()).unwrap();
    assert_eq!(engine, SuggestedSql::engine_statement("VACUUM archive.wide;"));
    assert_eq!(serde_json::to_value(&engine).unwrap(), engine_only);
    assert!(decode(serde_json::json!("ANALYZE archive.wide;")).is_err());
    for forged in [
        serde_json::json!("ANALYZE archive.wide;"),
        serde_json::json!({"parts":[{"kind":"product","text":"UNREGISTERED_PRODUCT_SQL"}]}),
        engine_only,
    ] {
        wire["follow_up"] = forged;
        assert!(decode(wire.clone()).is_err());
    }
}

#[test]
fn maintenance_identity_allows_a_duplicate_subject_reference() {
    let wide = table_reference("archive", "wide");
    assert_cleanup_absorbs_statistics(vec![wide.clone(), wide]);
}

#[test]
fn maintenance_identity_allows_a_supporting_table_reference_in_either_position() {
    let wide = table_reference("archive", "wide");
    let other = table_reference("public", "orders");
    assert_cleanup_absorbs_statistics(vec![other.clone(), wide.clone()]);
    assert_cleanup_absorbs_statistics(vec![wide, other]);
}

#[test]
fn stale_statistics_and_dead_rows_on_different_postgres_tables_stay_separate() {
    let base = report_snapshot("pg-demo");
    let wide = base.tables.iter().find(|t| t.name == "wide").unwrap();
    for (stats_schema, stats_name, cleanup_schema, cleanup_name) in
        [("shop", "Orders", "shop", "orders"), ("shop.eu", "orders", "shop", "eu.orders")]
    {
        let mut stats = wide.clone();
        stats.schema = stats_schema.into();
        stats.name = stats_name.into();
        stats.dead_rows = Some(0.0);
        let mut cleanup = wide.clone();
        cleanup.schema = cleanup_schema.into();
        cleanup.name = cleanup_name.into();
        cleanup.modifications_since_analyze = Some(0.0);
        let mut snapshot = base.clone();
        snapshot.tables = vec![stats, cleanup];
        let report = {
            let snapshot = snapshot.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(find(&report.findings, &format!("stale-stats:{stats_schema}.{stats_name}")).is_some());
        assert!(find(&report.findings, &format!("dead-rows:{cleanup_schema}.{cleanup_name}")).is_some());
        assert!(!report.refinement.iter().any(|d| d.rule == "dead-rows-carry-statistics"));

        // Moving the backlog onto the same table now permits absorption, even with its namesake still present.
        snapshot.tables[0].dead_rows = wide.dead_rows;
        snapshot.tables[1].dead_rows = Some(0.0);
        let report = {
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(find(&report.findings, &format!("stale-stats:{stats_schema}.{stats_name}")).is_none());
        assert!(find(&report.findings, &format!("dead-rows:{stats_schema}.{stats_name}")).is_some());
        assert!(report.refinement.iter().any(|d| d.rule == "dead-rows-carry-statistics"));
    }
}

#[test]
fn vacuum_backlogs_take_precedence_before_the_five_configuration_targets_are_ranked() {
    let mut scan = snapshot("postgres-demo.json");
    super::native_inputs::autovacuum_settings(&mut scan);
    for table in &mut scan.tables {
        table.rows = Some(20_000_000.0);
        table.updates = Some(2_000_000.0);
    }
    let mut behind = scan.tables[0].clone();
    behind.name = "behind".into();
    behind.rows = Some(30_000_000.0);
    behind.dead_rows = Some(14_000_000.0);
    behind.last_vacuum = None;
    let mut recent = behind.clone();
    recent.name = "recent".into();
    recent.last_vacuum = Some(scan.taken_at.clone());
    let mut capped = behind.clone();
    capped.name = "capped".into();
    capped.storage.get_or_insert_default().options = vec!["autovacuum_vacuum_max_threshold=100000".into()];
    scan.tables.extend([behind, recent, capped]);

    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&scan.server.engine)).unwrap();
    let owner = roster.require(&scan.server.engine).unwrap();
    let report = culprit_core::analysis::analyze_admitted(scan, &[], &roster, owner).unwrap();
    let sql = |id| super::granted_fix(&report.snapshot.server.engine, find(&report.findings, id).unwrap());
    let changes = sql("config:autovacuum-scale").unwrap();
    assert_eq!(changes.lines().count(), 5);
    for table in ["orders", "customers", "order_items", "products", "events"] {
        assert!(changes.contains(&format!("ALTER TABLE public.{table} SET ")), "{changes}");
    }
    assert_eq!(
        sql("dead-rows:public.behind").as_deref(),
        Some("VACUUM (ANALYZE) public.behind;\nALTER TABLE public.behind SET (autovacuum_vacuum_scale_factor = 0.02);")
    );
    assert_eq!(sql("dead-rows:public.capped").as_deref(), Some("VACUUM (ANALYZE) public.capped;"));
    assert!(sql("dead-rows:public.recent").is_none());
    assert!(!report.findings.iter().any(|finding| finding.id.as_str().starts_with("dead-rows:scale-factor:")));
}

#[test]
fn only_a_qualified_server_scale_can_take_over_a_table_finding() {
    let mut scan = snapshot("postgres-demo.json");
    let orders = scan.tables.iter_mut().find(|table| table.name == "orders").unwrap();
    orders.rows = Some(20_000_000.0);
    orders.updates = Some(2_000_000.0);
    let owns = |scan: &Snapshot, check, id| find(&super::pins::run(check, scan), id).is_some();
    for qualified in [false, true] {
        if qualified {
            super::native_inputs::autovacuum_settings(&mut scan);
        }
        assert_eq!(owns(&scan, "config", "config:autovacuum-scale"), qualified);
        assert_eq!(owns(&scan, "dead-rows", "dead-rows:scale-factor:public.orders"), !qualified);
    }
}

// C12: a table at its autovacuum trigger is between two runs, not behind; the demo's archive.wide (2.8 times its live
// rows dead) is, and its stale statistics are the same backlog: one finding, with ANALYZE in it.
#[test]
fn dead_rows_wait_for_the_tables_own_trigger_and_absorb_stale_statistics() {
    let s = report_snapshot("pg-demo");
    let report = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let wide = find(&report.findings, "dead-rows:archive.wide").expect("archive.wide is behind");
    assert!(wide.summary.contains("Autovacuum should visit it at about"), "{}", wide.summary);
    assert!(wide.summary.contains("Its statistics are behind too"), "{}", wide.summary);
    assert!(find(&report.findings, "stale-stats:archive.wide").is_none(), "absorbed by dead-rows");
    assert_eq!(
        super::granted_fix(&report.snapshot.server.engine, wide).as_deref(),
        Some("VACUUM (ANALYZE) archive.wide;\nALTER TABLE archive.wide SET (autovacuum_vacuum_scale_factor = 0.02);")
    );
    let verify = wide.verify.join(" ");
    assert!(verify.contains("dead-row count should fall below the table's autovacuum trigger"), "{verify}");
    assert!(
        verify.contains("last analyze time should be newer") && verify.contains("changes since analyze should fall"),
        "{verify}"
    );
    assert!(verify.contains("after representative writes"), "{verify}");

    // 25% of a busy table dead is just past the default trigger (50 + 20%): autovacuum's rhythm, not a backlog.
    let mut s = report_snapshot("pg-demo");
    let t = s.tables.iter_mut().find(|t| t.name == "orders").unwrap();
    t.dead_rows = Some(t.rows.unwrap() * 0.25);
    assert!(
        find(
            &{
                let snapshot = s.clone();
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            }
            .findings,
            "dead-rows:public.orders"
        )
        .is_none()
    );
    // With its own lower trigger, the same dead rows are well past it.
    let t = s.tables.iter_mut().find(|t| t.name == "orders").unwrap();
    t.storage.get_or_insert_with(TableStorage::default).options = vec!["autovacuum_vacuum_scale_factor=0.05".into()];
    assert!(
        find(
            &{
                let snapshot = s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            }
            .findings,
            "dead-rows:public.orders"
        )
        .is_some()
    );
}

fn stat(table: &str, rows: f64, modifications: f64) -> StatisticsInfo {
    StatisticsInfo {
        schema: "shop".into(),
        table: table.into(),
        name: format!("st_{table}"),
        last_updated: Some("2026-10-01T00:00:00Z".into()),
        rows: Some(rows),
        rows_sampled: Some(rows),
        modifications: Some(modifications),
        auto_created: true,
    }
}

// C13: SQL Server refreshes a statistic itself at MIN(500 + 20%, √(1000 n)); one still behind with AUTO_UPDATE on is one
// no query has compiled with since, which is Low.
#[test]
fn sql_server_stale_statistics_use_its_own_threshold() {
    let mut s = snapshot("mssql-demo.json");
    // 12K rows: SQL Server waits for 2,900 changes; 2,600 (21%) is fresh by its measure.
    s.statistics = vec![stat("products", 12_000.0, 2_600.0)];
    assert!(
        find(
            &{
                let snapshot = s.clone();
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            }
            .findings,
            "stale-stats:shop.products"
        )
        .is_none()
    );

    s.statistics = vec![stat("products", 20_000.0, 15_000.0)];
    let f = find(
        &{
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings,
        "stale-stats:shop.products",
    )
    .cloned()
    .expect("past the threshold");
    assert_eq!(f.severity, Severity::Low);
    // No plan the scan captured names the statistic: the next compile refreshes it, said as that, not as "no query
    // has used it" (a cached plan reused needn't compile).
    let next = "Automatic updates depend on the engine's thresholds and settings";
    assert!(f.caveats.iter().any(|c| c.contains(next)), "{:?}", f.caveats);
    assert!(!f.caveats.iter().any(|c| c.contains("no query has used it")), "{:?}", f.caveats);
    // With automatic updates off it stays stale for every query that reads the table.
    crate::check_analysis::set_database_option(&mut s, "is_auto_update_stats_on", "0");
    let f = find(
        &{
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings,
        "stale-stats:shop.products",
    )
    .cloned()
    .unwrap();
    assert!(!f.caveats.iter().any(|c| c.contains(next)));
}

// A staging SQL Server reading: "heavy queries in this workload read this table" for a table only tiny inserts and a monitoring
// query's text matched, next to the caveat that no query has compiled with its statistics since they fell behind.
#[test]
fn stale_statistics_name_heavy_reads_only_where_there_are_some() {
    let heavy = "Heavy queries in this workload read this table.";
    let mut s = snapshot("mssql-demo.json");
    s.statistics = vec![stat("products", 20_000.0, 15_000.0)];
    // AUTO_UPDATE_STATISTICS on: stale means nothing compiled with it, so nothing is said to read it.
    let f = find(
        &{
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings,
        "stale-stats:shop.products",
    )
    .cloned()
    .unwrap();
    assert!(!f.summary.contains(heavy), "{}", f.summary);
    // Off: the demo's lookup of products by id, 2% of database time, reads it.
    crate::check_analysis::set_database_option(&mut s, "is_auto_update_stats_on", "0");
    let f = find(
        &{
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings,
        "stale-stats:shop.products",
    )
    .cloned()
    .unwrap();
    assert!(!f.summary.contains(heavy), "quiet reads alone do not establish material cost");
    assert_eq!(f.severity, Severity::Low);
    // An insert into it, and a monitoring query whose text names it, read nothing worth the sentence.
    let w = s.workload.as_mut().unwrap();
    let insert = w.queries.iter_mut().find(|q| q.id == "6").unwrap();
    insert.text = "INSERT INTO [shop].[products] ([sku], [name]) VALUES (@P1, @P2)".into();
    insert.plan = None;
    let monitor = w.queries.iter_mut().find(|q| q.id == "5").unwrap();
    monitor.text = "SELECT s.name FROM sys.stats s WHERE OBJECT_NAME(s.object_id) LIKE '%products%'".into();
    monitor.plan = None;
    let f = find(
        &{
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings,
        "stale-stats:shop.products",
    )
    .cloned()
    .unwrap();
    assert!(!f.summary.contains(heavy), "{}", f.summary);
    assert_eq!(f.severity, Severity::Low);
}

// The aptabase reading: pg_stat_statements' 5,000 entries and their evictions are the server's. A database holding 22
// of them isn't the one sending many distinct statements, and isn't graded on the server's evictions.
#[test]
fn pg_stat_statements_evictions_are_the_servers_when_this_database_has_few_entries() {
    let evicting = |entries: f64| {
        let mut s = snapshot("postgres-demo.json");
        s.workload.as_mut().unwrap().eviction_rounds = Some(culprit_model::Counter::new(15000));
        set(&mut s, "pg_stat_statements.max", "5000");
        s.workload.as_mut().unwrap().query_count = entries;
        find(
            &{
                let snapshot = s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            }
            .findings,
            "config:pg_stat_statements.max",
        )
        .cloned()
        .expect("the evictions")
    };
    let f = evicting(22.0);
    assert_eq!(f.severity, Severity::Low, "15K evictions in 5 hours, but not this database's");
    assert!(f.summary.contains("This database has only 22 of them"), "{}", f.summary);
    // 22 statements now against a count kept since the reset: whose they were is a likelihood, not a fact.
    assert!(f.summary.contains("likely come from other databases"), "{}", f.summary);
    assert!(!f.summary.contains("the app sends"), "{}", f.summary);
    let f = evicting(4_000.0);
    assert_eq!(f.severity, Severity::Medium);
    assert!(f.summary.contains("the app sends many distinct statements"), "{}", f.summary);
}

// A cloud platform and a planner cost ratio don't establish that the chosen plans are wrong. In particular the
// default models caching too; it is not proof of spinning disks, and supplies no measured benefit from changing it.
#[test]
fn planner_cost_constants_alone_never_request_a_database_wide_change() {
    for (random, sequential) in [("4", "1"), ("8", "2"), ("4", "2"), ("100", "1")] {
        let mut s = snapshot("postgres-demo.json");
        {
            let server = &mut s.server;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
            let owner = roster.require(&server.engine).unwrap();
            server.set_platform_in(Some(culprit_model::platform::Platform::AmazonRds), owner).unwrap()
        };
        set(&mut s, "random_page_cost", random);
        set(&mut s, "seq_page_cost", sequential);
        let report = {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(find(&report.findings, "config:random_page_cost").is_none());
        assert_eq!(report.snapshot.setting("random_page_cost").unwrap().value, random);
    }
}

// The aptabase readings: `dealloc` counts rounds, each evicting 5% of the limit (at least 10), so "15K evictions" was
// about 3.8M entries. The count runs from the statistics reset and outlives restarts and a higher limit: the finding
// says since when, and its verify step is the count no longer growing, not the finding going away.
#[test]
fn pg_stat_statements_evictions_are_rounds_counted_since_the_reset() {
    let mut s = snapshot("postgres-demo.json");
    s.workload.as_mut().unwrap().eviction_rounds = Some(culprit_model::Counter::new(15397));
    set(&mut s, "pg_stat_statements.max", "5000");
    s.workload.as_mut().unwrap().query_count = 22.0;
    s.workload.as_mut().unwrap().window_start = Some("2023-04-17T10:00:21Z".into());
    let f = find(
        &{
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings,
        "config:pg_stat_statements.max",
    )
    .cloned()
    .expect("the evictions");
    assert_eq!(f.title, "pg_stat_statements ran out of room 15K times, evicting about 3.8M entries");
    assert!(f.summary.contains("It keeps at most 5000 distinct statements for the whole server"), "{}", f.summary);
    assert!(f.summary.contains("Since its statistics were reset on Apr 17, 2023"), "{}", f.summary);
    assert!(f.summary.contains("the least-used 5% of them, 250 entries at a limit of 5000"), "{}", f.summary);
    let metric = |label: &str| f.metrics.iter().find(|m| m.label == label).map(|m| m.value);
    assert_eq!(metric("Eviction rounds"), Some(15_397.0));
    assert_eq!(metric("Entries evicted (estimate)"), Some(15_397.0 * 250.0));
    assert!(metric("Evictions").is_none(), "a round isn't one eviction");
    assert!(f.verify.iter().any(|v| v.contains("the eviction rounds (15397 now) should not grow")), "{:?}", f.verify);
    assert!(f.caveats.iter().any(|c| c.contains("neither a restart nor a higher limit clears it")), "{:?}", f.caveats);
    // A small limit still evicts at least 10 a round; without the limit, only that floor is known.
    set(&mut s, "pg_stat_statements.max", "100");
    let f = find(
        &{
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings,
        "config:pg_stat_statements.max",
    )
    .cloned()
    .unwrap();
    assert!(f.title.ends_with("evicting about 154K entries"), "{}", f.title);
    s.settings.retain(|x| x.name != "pg_stat_statements.max");
    let f = find(
        &{
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings,
        "config:pg_stat_statements.max",
    )
    .cloned()
    .unwrap();
    assert!(f.title.ends_with("evicting at least 154K entries"), "{}", f.title);
    assert!(!f.summary.contains("likely come from") && !f.summary.contains("the app sends"), "{}", f.summary);
    assert_eq!(f.severity, Severity::Low, "whose statements fill it is unknown without the limit");
}

// The count outlives restarts and a higher limit, so after the fix the lifetime count could never clear: the previous
// scan's count tells the rounds that go on now, and a day without one closes the finding.
#[test]
fn pg_stat_statements_evictions_are_graded_on_the_rounds_since_the_previous_scan() {
    let mut s = snapshot("postgres-demo.json");
    s.workload.as_mut().unwrap().eviction_rounds = Some(culprit_model::Counter::new(15397));
    set(&mut s, "pg_stat_statements.max", "5000");
    s.workload.as_mut().unwrap().query_count = 4_000.0;
    s.workload.as_mut().unwrap().window_start = Some("2023-04-17T10:00:21Z".into());
    let mut before = s.clone();
    let id = "config:pg_stat_statements.max";
    let with_before = |before: &Snapshot, s: &Snapshot, dealloc: &str| {
        let mut before = before.clone();
        before.workload.as_mut().unwrap().eviction_rounds = Some(culprit_model::Counter::parse(dealloc).unwrap());
        let mut s = s.clone();
        s.evictions_before = culprit_core::analysis::history::eviction_comparison(&before, &s);
        {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
    };

    // No round in the two days since the previous scan: the table has had room, so no finding.
    before.taken_at = "2026-10-09T11:54:21Z".into();
    assert!(find(&with_before(&before, &s, "15397").findings, id).is_none());

    // 20 rounds since then: graded on those, 2.5K entries a day, not on the lifetime's.
    let r = with_before(&before, &s, "15377");
    let f = find(&r.findings, id).expect("rounds since the previous scan");
    assert_eq!(
        f.title,
        "pg_stat_statements ran out of room 20 times since Culprit's scan on Oct 9 at 11:54 UTC, evicting about 5.0K entries"
    );
    // The rate is the scans' (over a day or more of them), with the one since the reset beside it where the two differ
    // twofold, and not said a second time with the lifetime count.
    assert!(
        f.summary.contains(
            "20 of those rounds came since Culprit's scan on Oct 9 at 11:54 UTC: about 5.0K entries, about 2.5K a day (about "
        ),
        "{}",
        f.summary
    );
    assert!(f.summary.contains("a day since its statistics were reset)."), "{}", f.summary);
    assert!(
        f.summary.contains("it has run out of room 15K times, and each time it evicts the least-used 5% of them, 250 entries at a limit of 5000: about 3.8M entries in all."),
        "the lifetime count stays in the summary, without its rate: {}",
        f.summary
    );
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(
        f.metrics
            .iter()
            .find(|m| m.label == "Eviction rounds since Culprit's scan on Oct 9 at 11:54 UTC")
            .map(|m| m.value),
        Some(20.0)
    );
    // The room the change adds fills at the scans' rate.
    assert!(
        f.verify[0].contains("at about 2.5K new entries a day (the rate Culprit's scans measured it evicting them)"),
        "{:?}",
        f.verify
    );
    assert!(f.verify[0].contains("with none between them this finding is gone"), "{:?}", f.verify);

    // Two hours without a round says little: the finding stays, on the lifetime count.
    before.taken_at = "2026-10-11T09:54:21Z".into();
    let r = with_before(&before, &s, "15397");
    assert!(
        find(&r.findings, id)
            .expect("too soon to close")
            .title
            .starts_with("pg_stat_statements ran out of room 15K times")
    );

    // Statistics reset since the previous scan: the count is all new, read as it is.
    before.taken_at = "2026-10-09T11:54:21Z".into();
    before.workload.as_mut().unwrap().window_start = Some("2022-01-01T00:00:00Z".into());
    let r = with_before(&before, &s, "15397");
    assert!(
        find(&r.findings, id).expect("after a reset").title.starts_with("pg_stat_statements ran out of room 15K times")
    );
}

// The aptabase readings: after raising pg_stat_statements.max as advised, the count still holds the rounds from before
// it, which evicted 5% of the old limit. Counted at today's limit the entries would quadruple and the grade rise after
// the fix: a limit above its default counts them at the default's share, a floor, isn't graded on them, and says to
// compare two scans before raising it again.
#[test]
fn pg_stat_statements_evictions_after_the_limit_was_raised_are_a_floor() {
    let evicting = |default: &str| {
        let mut s = snapshot("postgres-demo.json");
        s.workload.as_mut().unwrap().eviction_rounds = Some(culprit_model::Counter::new(15397));
        s.settings.retain(|x| x.name != "pg_stat_statements.max");
        s.settings.push(Setting {
            name: "pg_stat_statements.max".into(),
            value: "20000".into(),
            default_value: Some(default.into()),
            scope: "server".into(),
        });
        // This database's statements fill it: 6,000 of 20,000.
        s.workload.as_mut().unwrap().query_count = 6_000.0;
        find(
            &{
                let snapshot = s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            }
            .findings,
            "config:pg_stat_statements.max",
        )
        .cloned()
        .expect("the evictions")
    };
    // At its default the limit was never raised: today's 5% is the estimate, and the grade stands.
    let f = evicting("20000");
    assert_eq!(f.title, "pg_stat_statements ran out of room 15K times, evicting about 15.4M entries");
    assert_eq!(f.severity, Severity::Medium);
    assert!(!f.caveats.iter().any(|c| c.contains("estimated at today's limit")), "{:?}", f.caveats);
    // Raised from 5000: the default's 250 a round is the floor.
    let f = evicting("5000");
    assert_eq!(f.title, "pg_stat_statements ran out of room 15K times, evicting at least 3.8M entries");
    assert_eq!(f.severity, Severity::Low, "the rounds may all be from before the raise");
    assert!(
        f.summary
            .contains("the least-used 5% of them: 1.0K entries at today's limit of 20000, 250 at its default of 5000"),
        "{}",
        f.summary
    );
    let metric = |label: &str| f.metrics.iter().find(|m| m.label == label).map(|m| m.value);
    assert_eq!(metric("Entries evicted (at least)"), Some(15_397.0 * 250.0));
    let fix = f.fix.clone().unwrap();
    assert!(fix.summary.starts_with("The limit is already above its default of 5000"), "{}", fix.summary);
    assert!(fix.summary.contains("compare the eviction rounds between two scans first"), "{}", fix.summary);
    assert!(f.caveats.iter().any(|c| c.contains("counted at the default's 250 a round, a floor")), "{:?}", f.caveats);
}

// The aptabase readings: config findings had no verify step. Each says what a re-scan shows once the change is in.
#[test]
fn every_config_finding_says_how_to_verify_it() {
    let mut pg = snapshot("postgres-demo.json");
    {
        let server = &mut pg.server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(Some(culprit_model::platform::Platform::AmazonRds), owner).unwrap()
    };
    set(&mut pg, "random_page_cost", "4");
    set(&mut pg, "seq_page_cost", "1");
    pg.workload.as_mut().unwrap().eviction_rounds = Some(culprit_model::Counter::new(15000));
    set(&mut pg, "pg_stat_statements.max", "5000");
    let report = {
        let snapshot = pg;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(find(&report.findings, "config:random_page_cost").is_none());
    assert!(find(&report.findings, "config:pg_stat_statements.max").is_some_and(|f| !f.verify.is_empty()));
    let mut all = report.findings;
    for name in ["mssql-demo.json", "mysql-demo.json"] {
        all.extend(
            {
                let snapshot = snapshot(name);
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            }
            .findings,
        );
    }
    let config: Vec<&Finding> = all.iter().filter(|f| f.check == "config").collect();
    assert!(config.len() >= 4, "{:?}", config.iter().map(|f| &f.id).collect::<Vec<_>>());
    for f in config {
        assert!(!f.verify.is_empty(), "{} has no way to verify it", f.id);
    }
}

// Demos 9e: "They crowd the store" with 7 statements overstated it. A handful of statements costs little now; the
// crowding is what capture mode ALL does once one-off statements arrive.
#[test]
fn query_store_capture_is_worded_by_how_many_statements_it_has() {
    let s = snapshot("mssql-demo.json");
    let f = find(
        &{
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings,
        "config:query-store-capture",
    )
    .cloned()
    .expect("capture mode ALL");
    assert_eq!(f.severity, Severity::Low);
    assert!(f.summary.contains("With 7 statements in the last 5 hours it costs little now"), "{}", f.summary);
    assert!(!f.summary.contains("They crowd the store"), "{}", f.summary);
    let mut busy = s;
    busy.workload.as_mut().unwrap().query_count = 12_000.0;
    let f = find(
        &{
            let snapshot = busy;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings,
        "config:query-store-capture",
    )
    .cloned()
    .unwrap();
    assert_eq!(f.severity, Severity::Medium);
    assert!(f.summary.contains("(12K statements in the last 5 hours). They crowd the store"), "{}", f.summary);
}

// C17: autovacuum freezes on its own from autovacuum_freeze_max_age; an age within twice that is freezing at work.
#[test]
fn xid_age_is_judged_against_autovacuum_freeze_max_age() {
    let mut s = report_snapshot("pg-demo");
    set(&mut s, "datfrozenxid_age", "700000000");
    set(&mut s, "autovacuum_freeze_max_age", "400000000");
    assert!(
        {
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings
        .iter()
        .all(|f| f.check != "xid-age"),
        "under 2 × 400M"
    );
    set(&mut s, "autovacuum_freeze_max_age", "200000000");
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let f = report.findings.iter().find(|f| f.check == "xid-age").expect("past 2 × 200M");
    assert!(f.summary.contains("autovacuum_freeze_max_age (200.0M), and this is 3.5 times that"), "{}", f.summary);
}

fn with_pressure(mut s: Snapshot, signals: Vec<Signal>) -> Snapshot {
    s.pressure = Some(Pressure {
        base: culprit_model::resources::Pressure { signals, ..Default::default() },
        ..Default::default()
    });
    culprit_core::dated_counters::counted_for(&mut s, 72.0);
    s
}

fn signal(key: &str, value: f64) -> Signal {
    Signal::new(key, key, value, SignalUnit::Percent, SignalScope::SinceStartup)
}

// C3: compiles and single-use plans are one cause (literal values); the plan-cache finding keeps the compile load.
#[test]
fn server_compiles_do_not_prove_this_database_causes_cpu_pressure() {
    let mut s = with_pressure(
        snapshot("mssql-demo.json"),
        vec![
            signal("compiles-per-batch", 45.0)
                .graded("under 10% is healthy".into(), SignalThresholds::AtLeast { watch: 10.0, bad: 25.0 }),
            Signal::new("batch-requests", "b", 200.0, SignalUnit::PerSecond, SignalScope::SinceStartup),
        ],
    );
    s.mssql_mut().unwrap().plan_cache = Some(PlanCacheUse {
        total_plans: 40_000.0,
        total_bytes: 2.0 * 1024.0 * 1024.0 * 1024.0,
        single_use_plans: 30_000.0,
        single_use_bytes: 1.2 * 1024.0 * 1024.0 * 1024.0,
    });
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(report.findings.iter().all(|f| f.check != "compile-pressure"));
    let cache = find(&report.findings, "query-family:plan-cache").expect("plan cache");
    assert!(!cache.summary.contains("CPU side of the same cause"));
    assert!(!cache.metrics.iter().any(|m| m.label == "Compiles per 100 batches"));
    assert_eq!(cache.severity, Severity::Medium);
}

// C2: an abandoned slot that keeps WAL and holds VACUUM back is one finding, the slot's.
#[test]
fn a_slot_holding_vacuum_back_joins_its_replica_finding() {
    let mut s = report_snapshot("pg-demo");
    let slot = s.pressure.as_ref().unwrap().replicas.iter().find(|r| r.name == "analytics_slot").cloned();
    assert!(slot.is_some(), "the demo keeps an inactive slot");
    super::native_inputs::replication_slot(
        &mut s,
        include_str!("inputs/inactive-slot.json"),
        OpenTransaction {
            session: "analytics_slot".into(),
            activity: culprit_model::resources::TransactionActivity::SlotInactive,
            holder: CleanupHolder::ReplicationSlot,
            xid_age: Some(5_000_000.0),
            ..OpenTransaction::default()
        },
    );
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(report.findings.iter().all(|f| f.check != "held-cleanup"));
    let lag = find(&report.findings, "replica-lag:analytics_slot").expect("replica finding");
    assert!(lag.summary.contains("It also holds VACUUM back by 5.0M transactions"), "{}", lag.summary);
}

// Accumulated network waits and oversized grants do not establish the exclusive cause of a query's elapsed time.
#[test]
fn network_waits_do_not_hide_a_heavy_query_without_an_exclusive_causal_measurement() {
    let base = snapshot("mssql-demo.json");
    let heavy = {
        let snapshot = base.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let Some(h) = heavy.findings.iter().find(|f| f.check == "heavy-query") else {
        return; // the demo has no heavy query to keep
    };
    let id = h.queries[0].id.clone();
    let with_network = |share: f64| {
        let mut s = base.clone();
        let q = s.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == id).unwrap();
        q.waits = vec![WaitStat {
            mechanism: None,
            category: "Network".into(),
            wait_type: None,
            wait_ms: Some(q.total_time_ms * share),
            tasks: None,
        }];
        {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
    };
    let r = with_network(0.3);
    assert!(find(&r.findings, &format!("heavy-query:{id}")).is_some(), "network timing does not exclude query work");
    let r = with_network(0.8);
    assert!(
        find(&r.findings, &format!("heavy-query:{id}")).is_some(),
        "accumulated network waits do not explain elapsed query time"
    );
    let net = find(&r.findings, &format!("network-wait:{id}")).expect("the network finding");
    assert!(net.metrics.iter().any(|m| m.unit == culprit_model::Unit::Ms && m.value > 0.0));
    assert!(net.impact.db_time_share.is_none(), "worker wait time is not a share of database elapsed time");
}

fn set_with_default(s: &mut Snapshot, name: &str, value: &str, default: &str) {
    s.settings.retain(|x| !x.name.eq_ignore_ascii_case(name));
    s.settings.push(Setting {
        name: name.into(),
        value: value.into(),
        default_value: Some(default.into()),
        scope: "server".into(),
    });
}

// Aptabase EU P4: after raising pg_stat_statements.max from 5,000 to 20,000, the 15,000 new slots fill first, at the
// ~3,000 entries a day the table evicted while full, and nothing is evicted for about 5 days whatever the statements
// do. One quiet day can't close the finding; the verify step says how long to wait, and why.
#[test]
fn pg_stat_statements_evictions_close_only_once_the_raised_room_has_had_time_to_fill() {
    let mut s = snapshot("postgres-demo.json");
    s.workload.as_mut().unwrap().eviction_rounds = Some(culprit_model::Counter::new(15397));
    set_with_default(&mut s, "pg_stat_statements.max", "5000", "5000");
    let w = s.workload.as_mut().unwrap();
    w.query_count = 22.0;
    w.window_start = Some("2023-04-17T10:00:21Z".into());
    w.window_hours = Some(1_273.08 * 24.0);
    let id = "config:pg_stat_statements.max";

    // Before the change: 15,397 rounds of 250 over 1,273 days, about 3,000 entries a day; 15,000 entries of new room.
    let f = find(
        &{
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings,
        id,
    )
    .cloned()
    .expect("the evictions");
    let verify = &f.verify[0];
    assert!(verify.starts_with("Re-scan once the change has taken effect, then 5 days later"), "{verify}");
    assert!(verify.contains("the eviction rounds (15397 now) should not grow"), "{verify}");
    assert!(verify.contains("at most 15K entries") && verify.contains("about 3.0K new entries a day"), "{verify}");
    assert!(verify.contains("a shorter quiet span proves nothing"), "{verify}");
    // EU P6: an entry is under half a kilobyte of shared memory; its text is in a file.
    let cost = f.fix.as_ref().and_then(|x| x.cost.clone()).unwrap();
    assert!(cost.contains("Under half a kilobyte") && cost.contains("9.8 MB for 20000 entries"), "{cost}");
    assert!(cost.contains("kept in a file on disk") && !cost.contains("2 KB"), "{cost}");

    // After the change: the limit reads 20,000 against its default of 5,000.
    set_with_default(&mut s, "pg_stat_statements.max", "20000", "5000");
    // The previous scan `days_quiet` days earlier counted the same rounds.
    let after = |s: &Snapshot, days_quiet: i64| {
        let mut before = s.clone();
        before.taken_at = chrono_like(&s.taken_at, -days_quiet);
        let mut s = s.clone();
        s.evictions_before = culprit_core::analysis::history::eviction_comparison(&before, &s);
        {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
    };
    assert!(find(&after(&s, 2).findings, id).is_some(), "two quiet days: the new room is still filling");
    assert!(find(&after(&s, 4).findings, id).is_some(), "four quiet days: still under the ~5 the room takes");
    assert!(find(&after(&s, 6).findings, id).is_none(), "six quiet days: past the room's fill, the table has room");

    // A table that churns fast fills new room within a day: a day is enough, as before.
    s.workload.as_mut().unwrap().window_hours = Some(24.0);
    let f = find(&after(&s, 0).findings, id).cloned().expect("no previous scan");
    assert!(f.verify[0].starts_with("Re-scan once the change has taken effect, then a day later"), "{:?}", f.verify);
    assert!(find(&after(&s, 1).findings, id).is_none(), "a quiet day closes it when the room fills in hours");
}

/// `taken_at` moved by whole days, for a previous scan's timestamp (`2026-10-11T11:54:21Z` style).
fn chrono_like(taken_at: &str, days: i64) -> String {
    let epoch = culprit_model::format::epoch_seconds(taken_at).expect("a timestamp") as i64 + days * 86_400;
    let (day, secs) = (epoch.div_euclid(86_400), epoch.rem_euclid(86_400));
    // Civil date from days since 1970 (Howard Hinnant's algorithm).
    let z = day + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3_600, secs % 3_600 / 60, secs % 60)
}

// MySQL demo MY-10: the slow query log's settings are dynamic, so its verify step names no restart; performance_schema
// is read only at startup, and its verify step says so.
#[test]
fn a_restart_is_named_only_where_the_setting_needs_one() {
    let s = snapshot("mysql-demo.json");
    let f = find(
        &{
            let snapshot = s.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings,
        "config:slow_query_log",
    )
    .cloned()
    .expect("the slow log is off");
    assert_eq!(f.verify, vec!["Re-scan once the change has taken effect: this finding is gone.".to_string()]);
    assert!(f.fix.as_ref().unwrap().summary.contains("long_query_time applies to new connections"), "{:?}", f.fix);
    let mut off = s;
    set(&mut off, "performance_schema", "OFF");
    let f = find(
        &{
            let snapshot = off;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .findings,
        "config:performance_schema",
    )
    .cloned()
    .expect("performance_schema off");
    assert!(f.verify[0].starts_with("Re-scan after the server has restarted with the change"), "{:?}", f.verify);
}

#[test]
fn fix_sql_keeps_a_snapshot_log_output_value_in_one_mysql_literal() {
    let mut s = snapshot("mysql-demo.json");
    set(&mut s, "log_output", "file's");
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let finding = find(&report.findings, "config:slow_query_log").unwrap();
    assert_eq!(
        super::granted_fix(&report.snapshot.server.engine, finding).as_deref(),
        Some(
            "SET PERSIST slow_query_log = 'ON';\nSET PERSIST long_query_time = 1;\nSET PERSIST log_output = 'FILE''S,TABLE';"
        )
    );
}

#[test]
fn mysql_and_mariadb_temporary_table_counts_do_not_establish_memory_limits() {
    for (base, query) in
        [(snapshot("mysql-demo.json"), "04cd7be9c366fadc"), (report_snapshot("mariadb-demo"), "375c64398248650e")]
    {
        for (engine, limit) in [("MEMORY", "1048576"), ("TempTable", "2147483648")] {
            let mut s = base.clone();
            set(&mut s, "internal_tmp_mem_storage_engine", engine);
            for setting in ["tmp_table_size", "max_heap_table_size", "temptable_max_ram"] {
                set(&mut s, setting, limit);
            }
            let report = {
                let snapshot = s;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            };
            let f = find(&report.findings, &format!("temp-spill:{query}")).expect("recorded disk tables");
            assert_eq!(f.actionability, Actionability::Information);
            assert_eq!(f.severity, Severity::Low);
            let disk_tables = f.metrics.iter().find(|m| m.is("view.temporary_work.disk_tables")).unwrap();
            assert_eq!(disk_tables.text.as_deref(), Some("20"));
            assert_eq!(f.metrics.len(), 1, "unmeasured bytes, timing and table counts stay unknown");
            assert_eq!(disk_tables.unit, Unit::Text);
            let fix = f.fix.as_ref().expect("investigation without an assumed memory remedy");
            assert_eq!(fix.sql, None, "native counts cannot size memory or prescribe session variables");
            assert_eq!(fix.cost, None);
            assert!(fix.summary.contains("establish the mechanism before changing memory limits"));
            assert_eq!(f.impact.db_time_share, None);
            assert_eq!(f.impact.time_ms_per_day, None);
        }
    }
}

// A count is useful context alongside measured query cost. It neither absorbs the latency finding nor explains its
// time: removing the count leaves the independently measured heavy-query evidence intact.
#[test]
fn temporary_table_counts_preserve_independent_query_latency_evidence() {
    let mut s = snapshot("mysql-demo.json");
    let query = "04cd7be9c366fadc";
    let with_counts = {
        let snapshot = s.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let temporary = find(&with_counts.findings, &format!("temp-spill:{query}")).expect("native resource context");
    let heavy = find(&with_counts.findings, &format!("heavy-query:{query}")).expect("independent measured query cost");
    assert_eq!(temporary.actionability, Actionability::Information);
    assert_eq!(temporary.impact.db_time_share, None);
    assert!(heavy.impact.db_time_share.is_some_and(|share| share > 0.0));

    s.workload.as_mut().unwrap().queries.iter_mut().find(|q| q.id == query).unwrap().temporary_work = None;
    let without_counts = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(find(&without_counts.findings, &format!("temp-spill:{query}")).is_none());
    let independent = find(&without_counts.findings, &format!("heavy-query:{query}")).expect("latency remains known");
    assert_eq!(independent.impact.db_time_share, heavy.impact.db_time_share);
    assert_eq!(independent.severity, heavy.severity);
}

// A smaller counter in a new reset window does not establish an improvement. Preserve the new native total without
// deriving bytes, elapsed savings or a counter difference whose continuity was never established.
#[test]
fn temporary_work_verification_requires_latency_and_counter_continuity() {
    let mut later = report_snapshot("pg-demo");
    let before = {
        let snapshot = later.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let id = "temp-spill:9065391607317686058";
    let original = find(&before.findings, id).expect("native temporary blocks");
    let written = original.metrics.iter().find(|m| m.is("view.temporary_work.written_blocks")).unwrap();
    assert_eq!(written.text.as_deref(), Some("543988"));

    let reset = later.taken_at.clone();
    later.taken_at = chrono_like(&later.taken_at, 1);
    let workload = later.workload.as_mut().unwrap();
    workload.window_start = Some(reset.clone());
    workload.window_end = Some(later.taken_at.clone());
    workload.window_hours = Some(24.0);
    workload.timeline = None;
    let query = workload.queries.iter_mut().find(|q| q.id == "9065391607317686058").unwrap();
    query.first_seen = Some(reset);
    query.last_seen = Some(later.taken_at.clone());
    query.trend = None;
    let Some(StatementTemporaryWork::BlockIo { written_blocks, bytes_per_block, .. }) = query.temporary_work.as_mut()
    else {
        panic!("the native fixture records block I/O");
    };
    assert_eq!(*bytes_per_block, None);
    *written_blocks = Some(Counter::new(3));

    let after = {
        let snapshot = later;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let current = find(&after.findings, id).expect("a smaller positive counter still records work");
    let written = current.metrics.iter().find(|m| m.is("view.temporary_work.written_blocks")).unwrap();
    assert_eq!(written.text.as_deref(), Some("3"));
    assert!(current.metrics.iter().all(|m| m.unit == Unit::Text), "no measured block size or timing");
    assert_eq!(current.actionability, Actionability::Information);
    assert_eq!(current.impact.db_time_share, None);
    assert_eq!(current.impact.time_ms_per_day, None);
    assert_eq!(current.verify, original.verify);
    for f in [current, original] {
        let verify = &f.verify[0];
        assert!(verify.contains("independently measured query latency under comparable load"), "{verify}");
        assert!(verify.contains("source identity, scope and reset continuity are verified"), "{verify}");
        assert!(verify.contains("do not reset production statistics"), "{verify}");
        assert!(f.fix.as_ref().unwrap().sql.is_none());
    }
}

// MariaDB demo: with the slow log writing to its table, MariaDB counts a logged statement's whole run as its lock time
// (375c…: 49,963.3 ms of lock in 49,963.9 ms). That number isn't kept for real, so the report holds none, and no check
// reads the statement as waiting on locks.
#[test]
fn mariadb_lock_time_that_is_the_whole_run_is_unknown() {
    let s = report_snapshot("mariadb-demo");
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let w = report.snapshot.workload.as_ref().unwrap();
    let q = w.queries.iter().find(|q| q.id.starts_with("375c")).expect("the GROUP BY over a million rows");
    assert_eq!(q.spread.as_ref().and_then(|s| s.lock_ms), None);
    assert!(q.waits.iter().all(|w| w.category != "Lock"), "{:?}", q.waits);
    assert!(
        report
            .snapshot
            .notes
            .iter()
            .any(|n| n.message.text().contains("whole run of a statement the slow query log writes")),
        "{:?}",
        report.snapshot.notes
    );
    for f in report.findings.iter().filter(|f| f.queries.iter().any(|r| r.id == q.id)) {
        assert!(
            !f.summary.contains("waiting on locks") && !f.title.contains("waiting on locks"),
            "{}: {}",
            f.id,
            f.title
        );
    }
    // Read again (a saved report is prepared already): nothing changes and the note isn't repeated.
    let again = {
        let snapshot = report.snapshot.clone();
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let notes =
        |r: &Report| r.snapshot.notes.iter().filter(|n| n.message.text().contains("slow query log writes")).count();
    assert_eq!(notes(&again), 1);
}
