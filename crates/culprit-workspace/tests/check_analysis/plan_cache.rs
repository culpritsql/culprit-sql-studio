//! The single-use plan finding's fix is something the reader can run where the server lives.

use crate::capture_fixtures::mssql_test_ext::SnapshotMssqlTestExt;
use culprit_core::SnapshotDraft as Snapshot;
use culprit_model::platform::Platform;
use culprit_mssql::plan_cache::PlanCacheUse;

fn snapshot(platform: Option<Platform>) -> Snapshot {
    let text = std::fs::read_to_string(format!("{}/../../fixtures/mssql-demo.json", env!("CARGO_MANIFEST_DIR")))
        .expect("fixture");
    let mut s: Snapshot = serde_json::from_str(&text).expect("snapshot");
    {
        let server = &mut s.server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(platform, owner).unwrap()
    };
    let gb = 1024.0 * 1024.0 * 1024.0;
    s.mssql_mut().unwrap().plan_cache = Some(PlanCacheUse {
        single_use_plans: 40_000.0,
        single_use_bytes: 2.0 * gb,
        total_plans: 50_000.0,
        total_bytes: 3.0 * gb,
    });
    s
}

fn fix(platform: Option<Platform>) -> (String, Option<String>) {
    let report = {
        let snapshot = snapshot(platform);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let f = report.findings.iter().find(|f| f.id == "query-family:plan-cache").expect("the plan-cache finding");
    let fix = f.fix.clone().expect("a fix");
    (fix.summary, super::granted_fix(&report.snapshot.server.engine, f))
}

#[test]
fn single_use_plan_advice_requires_an_unambiguous_off_setting_at_the_native_scope() {
    use culprit_mssql::catalog::settings::SettingsCatalog;
    let cache = |snapshot: &Snapshot| {
        super::pins::run("query-family", snapshot)
            .into_iter()
            .find(|f| f.id == "query-family:plan-cache")
            .expect("the cache usage remains measured")
    };
    for (platform, catalog, name) in [
        (None, SettingsCatalog::Server, "optimize for ad hoc workloads"),
        (Some(Platform::AzureSqlDatabase), SettingsCatalog::Scoped, "OPTIMIZE_FOR_AD_HOC_WORKLOADS"),
        (Some(Platform::AmazonRds), SettingsCatalog::Server, "optimize for ad hoc workloads"),
    ] {
        let mut source = snapshot(platform);
        source.settings.retain(|row| !row.name.eq_ignore_ascii_case(name));
        let reading = |value| catalog.application(name, Some(value), Some(value), None).unwrap();
        let enabled = reading("1");
        let disabled = reading("0");
        let mut wrong_scope = disabled.clone();
        wrong_scope.scope = "session".into();
        let mut duplicate = disabled.clone();
        duplicate.name = name.to_ascii_uppercase();
        let mut reference = source.clone();
        reference.settings.push(enabled.clone());
        let safe = cache(&reference);
        let parameterize = safe.fix.as_ref().unwrap();
        assert!(parameterize.sql.is_none());
        for rows in [
            vec![],
            vec![reading("unknown")],
            vec![wrong_scope],
            vec![disabled.clone(), duplicate],
            vec![disabled, enabled],
        ] {
            let mut observed = source.clone();
            observed.settings.extend(rows);
            let advice = cache(&observed);
            assert_eq!(advice.summary, safe.summary, "{name}");
            let fix = advice.fix.as_ref().unwrap();
            assert!(fix.sql.is_none(), "{name}");
            assert_eq!(fix.summary, parameterize.summary);
        }
    }
}

#[test]
fn the_ad_hoc_setting_is_changed_where_the_server_keeps_it() {
    let (_, sql) = fix(None);
    assert!(sql.as_deref().is_some_and(|s| s.contains("sp_configure 'optimize for ad hoc workloads'")), "{sql:?}");
    // Azure SQL Database keeps it per database.
    let (_, sql) = fix(Some(Platform::AzureSqlDatabase));
    assert_eq!(sql.as_deref(), Some("ALTER DATABASE SCOPED CONFIGURATION SET OPTIMIZE_FOR_AD_HOC_WORKLOADS = ON;"));
    // RDS refuses sp_configure: its parameter group, and no SQL.
    let (summary, sql) = fix(Some(Platform::AmazonRds));
    assert_eq!(sql, None);
    assert!(summary.contains("DB parameter group"), "{summary}");
}

// The false flag: the plan cache counts each plan from its own compile. A plan cached 30 days ago (900 s in all) next
// to one compiled an hour ago (100 s) read as 90% of database time, so heavy-query named the old one. By the time each
// spends an hour, the recent one is the heavy one, and the old one is about 1%.
#[test]
fn a_plan_cached_for_a_month_claims_what_it_costs_an_hour() {
    let mut s = snapshot(None);
    s.mssql_mut().unwrap().plan_cache = None;
    let w = s.workload.as_mut().unwrap();
    w.queries.truncate(2);
    w.source = "Plan cache".into();
    w.kind = Some(culprit_model::WorkloadKind::PlanCache);
    w.windowed = false;
    w.timeline = None;
    w.window_end = Some("2026-10-11T12:00:00Z".into());
    w.window_start = Some("2026-09-11T12:00:00Z".into());
    w.window_hours = Some(720.0);
    let (old, recent) = (w.queries[0].id.clone(), w.queries[1].id.clone());
    for (q, (ms, first)) in
        w.queries.iter_mut().zip([(900_000.0, "2026-09-11T12:00:00Z"), (100_000.0, "2026-10-11T11:00:00Z")])
    {
        q.total_time_ms = ms;
        q.executions = 1_000.0;
        q.mean_time_ms = ms / 1_000.0;
        q.first_seen = Some(first.into());
        q.trend = None;
        q.plans.clear();
    }
    w.total_time_ms = 1_000_000.0;
    // What the collector records: each plan's time an hour of its own life, summed.
    w.hourly_time_ms = Some(900_000.0 / 720.0 + 100_000.0 / 1.0);
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let share = |id: &str| {
        report
            .findings
            .iter()
            .filter(|f| f.queries.iter().any(|q| q.id == id))
            .filter_map(|f| f.impact.db_time_share)
            .fold(0.0, f64::max)
    };
    // The old plan claims what it costs an hour, about 1%: no heavy-query, and nothing above it.
    assert!(share(&old) < 0.02, "old plan graded at {}", share(&old));
    assert!(!report.findings.iter().any(|f| f.id.as_str() == format!("heavy-query:{old}")));
    // The recent one keeps its raw share (10%), which can only understate it.
    assert!((share(&recent) - 0.1).abs() < 1e-9, "recent plan graded at {}", share(&recent));
}

// The PostgreSQL demo: a family of statements split by their value lists' lengths named no statement in its fix, and
// its brief said "No statement of the application is named here" beside a caveat quoting one. The fix says where the
// change is: the code that sends the statement it quotes.
#[test]
fn a_family_fix_points_at_the_statement_it_quotes() {
    let text = std::fs::read_to_string(format!("{}/../../fixtures/postgres-demo.json", env!("CARGO_MANIFEST_DIR")))
        .expect("fixture");
    let mut s: Snapshot = serde_json::from_str(&text).expect("snapshot");
    let sample = "SELECT count(*) FROM (VALUES ($1),($2)) v(x) JOIN orders o ON o.id = v.x";
    s.query_families = vec![culprit_model::workload::QueryFamily {
        key: "f2f04171f37597d5793a740be1361d5c".into(),
        sample: sample.into(),
        variants: 6.0,
        executions: 6.0,
        total_time_ms: 1.0,
        cached_bytes: None,
        query_ids: vec!["1".into(), "2".into()],
    }];
    let report = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let f = report.findings.iter().find(|f| f.check == "query-family").expect("the family");
    let fix = &f.fix.as_ref().unwrap().summary;
    assert!(
        fix.starts_with(
            "In the code that sends this statement (one copy is quoted below, as recorded), pass value lists"
        ),
        "{fix}"
    );
    assert!(f.caveats.iter().any(|c| c == &format!("One of them, as recorded:\n{sample}")), "{:?}", f.caveats);
}
