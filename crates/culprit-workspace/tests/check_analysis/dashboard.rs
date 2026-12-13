//! The dashboard on the demo reports: every tile says something on every engine, statuses follow the evidence, and a
//! live read re-ranks what needs a look.

use culprit_core::analysis::dashboard::{with_now, without_now};
use culprit_core::{LiveState, Report};
use culprit_model::reports::dashboard::{Dashboard, Tile, TileKey, TileStatus};
use culprit_model::{
    EngineId, Severity,
    deadlock::DeadlockReport,
    workload::{Timeline, TimelineSource},
};
use culprit_protocol::Session;

fn report(name: &str) -> Report {
    let text = std::fs::read_to_string(format!("{}/../../fixtures/{name}.report.json", env!("CARGO_MANIFEST_DIR")))
        .expect("fixture");
    serde_json::from_str(&text).expect("report")
}

fn tile(d: &Dashboard, key: TileKey) -> &Tile {
    d.tile(key).expect("tile")
}

#[test]
fn storage_status_uses_file_identity_instead_of_ids_or_display_text() {
    use culprit_model::{
        FileKind, Metric,
        finding::{Subject, SubjectKind},
        resources::FileScope,
    };
    let mut r = report("mssql-demo");
    let mut file = r.snapshot.pressure.as_ref().unwrap().files[0].clone();
    file.name = "data, archive".into();
    file.name_token = Some(super::fixture_file_token(&file.name));
    file.kind = FileKind::Data;
    file.database = Some("shop".into());
    file.scope = Some(FileScope::Database);
    file.reads = 10_000.0;
    file.read_ms = Some(400_000.0);
    let mut other_database = file.clone();
    other_database.database = Some("another database".into());
    let mut shared = file.clone();
    shared.scope = Some(FileScope::Server);
    let mut other_name = file.clone();
    other_name.name = "archive".into();
    other_name.name_token = Some(super::fixture_file_token(&other_name.name));
    r.snapshot.pressure.as_mut().unwrap().files = vec![file.clone(), other_database, shared, other_name];
    r.snapshot.redaction_stamps = Some(culprit_model::resources::StorageIdentities::fixture_stamps(
        &r.snapshot.server.database,
        &r.snapshot.pressure.as_ref().unwrap().files,
    ));
    let mut finding = r.findings[0].clone();
    r.findings.clear();
    finding.check = culprit_model::CheckId::parse("slow-storage").unwrap();
    finding.id = culprit_model::FindingId::parse("slow-storage:opaque").unwrap();
    finding.subject = Subject { kind: SubjectKind::Database, name: "shop".into() };
    finding.actionability = culprit_model::finding::Actionability::NeedsAttention;
    finding.facts = Default::default();
    finding.severity = Severity::High;
    finding.metrics = vec![Metric::text("Translated file label", "unrelated display text")];
    finding.facts.storage_files = vec![file.reference()];
    r.findings.push(finding);
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let statuses: Vec<_> = tile(&d, TileKey::Storage).items.iter().map(|item| item.status).collect();
    assert_eq!(
        statuses,
        [Some(TileStatus::Bad), Some(TileStatus::Info), Some(TileStatus::Info), Some(TileStatus::Info)]
    );
}

fn session(id: &str, state: &str) -> Session {
    Session {
        resource_usage: None,
        progress_eligible: None,
        sql_context: None,
        activity_key: None,
        action_target: None,
        id: id.into(),
        user: None,
        application: None,
        host: None,
        database: None,
        state: state.into(),
        command: None,
        wait: None,
        waiting_on_lock: None,
        wait_resources: None,
        wait_ms: None,
        blocked_by: None,
        elapsed_ms: None,
        transaction_ms: None,
        cpu_ms: None,
        reads: None,
        sql: None,
        maintenance: None,
    }
}

fn live(sessions: Vec<Session>, engine: EngineId) -> LiveState {
    let blocking = {
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap();
        let owner = roster.require(&engine).unwrap();
        culprit_core::blocking::analyze_in(owner.spec(), &sessions, &[], &[])
    };
    LiveState {
        activity_census: None,
        session_census: None,
        session_action_route: None,
        notes: Vec::new(),
        taken_at: "2026-10-11T12:00:00Z".into(),
        sessions,
        waits: vec![],
        session_actions: vec![],
        session_actions_note: None,
        blocking,
    }
}

#[test]
fn every_engine_gets_every_tile_with_a_takeaway() {
    for name in ["mssql-demo", "mssql-demo-staging", "pg-demo", "mysql-demo", "mariadb-demo"] {
        let d = {
            let report: &culprit_core::Report = &report(name);
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::dashboard_in(
                report,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        assert_eq!(d.tiles.len(), 14, "{name}");
        for t in &d.tiles {
            assert!(t.takeaway.ends_with('.'), "{name} {:?}: one full sentence: {}", t.key, t.takeaway);
            assert!(!t.takeaway.contains("  ") && !t.takeaway.contains(".."), "{name}: {}", t.takeaway);
        }
        // The headline is the most urgent tile's takeaway, or says nothing needs a look.
        match d.attention.first() {
            Some(key) => assert_eq!(d.headline, tile(&d, *key).takeaway),
            None => assert!(d.headline.starts_with("Nothing needs a look")),
        }
        assert!(d.attention.iter().all(|k| matches!(tile(&d, *k).status, TileStatus::Bad | TileStatus::Watch)));
    }
}

#[test]
fn without_query_statistics_the_headline_says_how_to_turn_them_on() {
    let d = {
        let report: &culprit_core::Report = &report("mssql-demo-staging");
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(d.attention.first(), Some(&TileKey::Statistics), "{:?}", d.attention);
    assert_eq!(d.headline, tile(&d, TileKey::Statistics).takeaway);
}

#[test]
fn without_query_statistics_the_statistics_tile_leads_with_the_fix() {
    let r = report("mssql-demo-staging");
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let stats = tile(&d, TileKey::Statistics);
    assert_eq!(stats.status, TileStatus::Bad);
    assert!(stats.takeaway.contains("Query Store is OFF"), "{}", stats.takeaway);
    assert_eq!(
        super::granted_suggested(&r.snapshot.server.engine, stats.fix_sql.as_ref()).as_deref(),
        Some("ALTER DATABASE CURRENT SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE);")
    );
    for key in [TileKey::DbTime, TileKey::TopQueries, TileKey::Plans] {
        assert_eq!(tile(&d, key).status, TileStatus::Unavailable, "{key:?}");
    }
    // Findings still come from tables, indexes and settings.
    let count = format!("{} opportunities", r.summary.opportunities);
    assert!(tile(&d, TileKey::Findings).takeaway.starts_with(&count), "{}", tile(&d, TileKey::Findings).takeaway);
}

#[test]
fn postgres_says_why_there_are_no_waits() {
    // A scan that recorded no waits (the demo report carries a sampled mix; take it away).
    let mut r = report("pg-demo");
    r.snapshot.waits.clear();
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let waits = tile(&d, TileKey::Waits);
    assert_eq!(waits.status, TileStatus::Unavailable);
    assert!(waits.takeaway.starts_with("PostgreSQL keeps no history"), "{}", waits.takeaway);
}

#[test]
fn top_queries_and_plans_link_to_queries() {
    let mut r = report("mssql-demo");
    // Query 8 switched plans in the window; give it a share the tile lists (it lists switches over 2% of the time).
    let w = r.snapshot.workload.as_mut().unwrap();
    let total = w.total_time_ms;
    w.queries.iter_mut().find(|q| q.id == "8").unwrap().total_time_ms = total * 0.12;
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let top = tile(&d, TileKey::TopQueries);
    assert!(
        top.takeaway.starts_with("One query is ") && top.takeaway.contains("% of database time"),
        "{}",
        top.takeaway
    );
    let ids: Vec<&str> = r.snapshot.workload.as_ref().unwrap().queries.iter().map(|q| q.id.as_str()).collect();
    assert!(top.items.iter().all(|i| ids.contains(&i.query_id.as_deref().unwrap())));
    let plans = tile(&d, TileKey::Plans);
    assert!(plans.takeaway.contains("current query plans have something to fix"), "{}", plans.takeaway);
    assert!(plans.items.iter().all(|i| i.query_id.is_some()));
    // The one query that switched plans in the window shows on the database time tile.
    let db = tile(&d, TileKey::DbTime);
    assert_eq!(db.items.len(), 1);
    assert!(db.detail.as_deref().unwrap().contains("switched plans"));
}

#[test]
fn plans_tile_keeps_individual_assessment_notes_in_the_plan() {
    let r = report("pg-demo");
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let plans = tile(&d, TileKey::Plans);
    assert_eq!(plans.detail.as_deref(), Some("8 current queries have plans. 4 past or one-off queries are excluded."));
    let query = r.snapshot.queries().iter().find(|q| q.plan.is_some()).expect("a captured plan");
    let reading = {
        let snapshot: &culprit_core::SnapshotDraft = &r.snapshot;
        let plan: &culprit_portable_roster::BuiltinPlan = query.plan.as_ref().unwrap();
        let roster = if snapshot.server.engine == plan.engine.clone() {
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap()
        } else {
            culprit_portable_roster::builtin_roster()
        };
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let view = culprit_core::engines::PlanView::resolve(plan, &roster).unwrap();
        culprit_core::analysis::query_plan_insights_in(
            snapshot,
            query,
            culprit_core::analysis::plan_presentation::PlanInput::from_view(view),
            Some(culprit_model::engine_access::EngineAccess::admitted(owner)),
        )
    };
    assert!(reading.note.as_deref().is_some_and(|note| note.contains("parameter values")));
}

#[test]
fn findings_count_by_severity_and_show_the_top_three() {
    let r = report("pg-demo");
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let f = tile(&d, TileKey::Findings);
    // The demo spends about 13 minutes a day running queries: its worst findings are Medium (a minute a day or more,
    // under ten), so the tile asks to watch rather than act.
    let count = |s: Severity| r.findings.iter().filter(|x| x.severity == s).count() as f64;
    assert_eq!(count(Severity::High), 0.0);
    assert_eq!(f.status, TileStatus::Watch);
    assert_eq!(f.metric("high").and_then(|m| m.value), Some(0.0));
    assert_eq!(f.metric("medium").and_then(|m| m.value), Some(count(Severity::Medium)));
    assert_eq!(f.items.len(), 3);
    assert!(f.items.iter().all(|i| i.finding_id.is_some()));
}

#[test]
fn a_trend_compares_the_last_stretch_with_what_came_before() {
    let mut r = report("mssql-demo");
    let w = r.snapshot.workload.as_mut().unwrap();
    // Eight hourly buckets; the last two (a quarter) run at three times the rate of the six before.
    let starts: Vec<String> = (0..8).map(|h| format!("2026-10-11T{:02}:00:00Z", h + 2)).collect();
    w.window_start = Some(starts[0].clone());
    w.timeline = Some(Timeline {
        source: TimelineSource::IntervalHistory,
        starts,
        end: "2026-10-11T10:00:00Z".into(),
        time_ms: vec![
            Some(10_000.0),
            Some(10_000.0),
            Some(10_000.0),
            Some(10_000.0),
            Some(10_000.0),
            Some(10_000.0),
            Some(30_000.0),
            Some(30_000.0),
        ],
        executions: vec![Some(1.0); 8],
        unknown: None,
    });
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let db = tile(&d, TileKey::DbTime);
    assert_eq!(db.status, TileStatus::Bad);
    assert_eq!(db.takeaway, "Database time is up 3.0× in the last 2 hours compared with the 6 hours before.");
    assert_eq!(d.attention.first(), Some(&TileKey::DbTime), "a jump in database time comes before findings");
}

#[test]
fn deadlocks_are_grouped_and_postgres_only_counts_them() {
    let mut r = report("mssql-demo");
    // Reuse the graph corpus under a synthetic database-scoped report to test grouping.
    let sample = super::mssql_deadlock_sample();
    r.snapshot.deadlocks = Some(DeadlockReport { scope: Some(culprit_model::MeasurementScope::Database), ..sample });
    r.snapshot.taken_at = "2026-10-11T14:00:00Z".into();
    r = {
        let snapshot = r.snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let t = tile(&d, TileKey::Deadlocks);
    assert_eq!(t.status, TileStatus::Info, "two historical events follow the check's Low assessment");
    // The sample covers six hours, and the tile says so.
    assert!(t.takeaway.starts_with("2 deadlocks in the last 6 hours"), "{}", t.takeaway);
    assert!(!t.items.is_empty());

    let mut r = report("pg-demo");
    r.snapshot.deadlocks = Some(DeadlockReport {
        scope: Some(culprit_model::MeasurementScope::Database),
        source: "pg_stat_database".into(),
        since_hours: 24.0,
        counted: Some(12.0),
        counted_since: Some("2026-10-05T12:00:00Z".into()),
        ..Default::default()
    });
    r.snapshot.taken_at = "2026-10-11T12:00:00Z".into();
    r = {
        let snapshot = r.snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let t = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    }
    .tile(TileKey::Deadlocks)
    .cloned()
    .unwrap();
    assert_eq!(t.status, TileStatus::Info, "two deadlocks a day are historical context under the check's rule");
    assert_eq!(
        t.takeaway,
        "PostgreSQL counted 12 deadlocks in the 6.0 days since its statistics were reset; it keeps no details to explain them."
    );
    r.snapshot.deadlocks.as_mut().unwrap().counted = Some(72.0);
    r = {
        let snapshot = r.snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(
        tile(
            &{
                let report: &culprit_core::Report = &r;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                let owner = roster.require(&report.snapshot.server.engine).unwrap();
                culprit_core::analysis::dashboard_in(
                    report,
                    culprit_model::engine_access::EngineAccess::admitted(owner),
                    culprit_core::CheckEngines::Admitted(&roster).plans(),
                )
                .unwrap()
            },
            TileKey::Deadlocks
        )
        .status,
        TileStatus::Watch,
        "a substantial measured historical rate retains its warning"
    );
}

fn postgres_dashboard() -> (Dashboard, &'static culprit_model::Profile) {
    let report = report("pg-demo");
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
    let owner = roster.require(&report.snapshot.server.engine).unwrap();
    let board = culprit_core::analysis::dashboard_in(
        &report,
        culprit_model::engine_access::EngineAccess::admitted(owner),
        culprit_core::CheckEngines::Admitted(&roster).plans(),
    )
    .unwrap();
    (board, owner.spec())
}

#[test]
fn the_engine_classifies_idle_native_sessions_before_the_live_tile_counts_activity() {
    use culprit_portable_roster::engine_ids;
    let roster = culprit_portable_roster::builtin_roster();
    for (engine, idle) in
        [(engine_ids::MSSQL, "Sleeping"), (engine_ids::MYSQL, "Sleep"), (engine_ids::POSTGRES, "idle")]
    {
        let owner = roster.require(&engine).unwrap();
        let mut idle_tx = session("2", idle);
        idle_tx.transaction_ms = Some(2_000.0);
        let sample = live(vec![session("1", idle), idle_tx, session("3", "active")], engine);
        let tile = culprit_core::analysis::dashboard::now(owner.spec(), &sample);
        assert_eq!(tile.metric("active").unwrap().value, Some(1.0));
        assert_eq!(tile.metric("idle-in-transaction").unwrap().value, Some(1.0));
    }
}

#[test]
fn a_live_read_puts_blocking_first() {
    let (mut d, profile) = postgres_dashboard();
    assert_eq!(tile(&d, TileKey::Now).status, TileStatus::Info, "not read yet");

    let mut head = session("57", "idle in transaction");
    head.transaction_ms = Some(720_000.0);
    let waiters: Vec<Session> = (0..6)
        .map(|i| {
            let mut s = session(&format!("{}", 60 + i), "active");
            s.blocked_by = Some("57".into());
            s.wait_ms = Some(40_000.0);
            s.elapsed_ms = Some(40_000.0);
            s
        })
        .collect();
    with_now(profile, &mut d, &live([vec![head], waiters].concat(), culprit_portable_roster::engine_ids::POSTGRES));
    let now = tile(&d, TileKey::Now);
    assert_eq!(now.status, TileStatus::Bad);
    assert_eq!(d.attention.first(), Some(&TileKey::Now));
    assert_eq!(d.headline, now.takeaway);
    assert_eq!(now.metric("blocked").and_then(|m| m.value), Some(6.0));

    with_now(profile, &mut d, &live(vec![session("1", "idle")], culprit_portable_roster::engine_ids::POSTGRES));
    assert_eq!(tile(&d, TileKey::Now).takeaway, "Nothing is running right now.");
    without_now(&mut d, "The server closed the connection");
    let now = tile(&d, TileKey::Now);
    assert_eq!(now.status, TileStatus::Unavailable);
    assert_eq!(now.takeaway, "Couldn't read sessions: The server closed the connection");
}

#[test]
fn brief_locks_and_recent_idle_transactions_do_not_raise_live_alarms() {
    let (mut d, profile) = postgres_dashboard();
    let head = session("1", "idle");
    let mut waiting = session("2", "active");
    waiting.blocked_by = Some("1".into());
    waiting.wait_ms = Some(10.0);
    with_now(profile, &mut d, &live(vec![head, waiting], culprit_portable_roster::engine_ids::POSTGRES));
    assert_eq!(tile(&d, TileKey::Now).status, TileStatus::Info);
    let mut idle = session("1", "idle in transaction");
    idle.transaction_ms = Some(90_000.0);
    with_now(profile, &mut d, &live(vec![idle.clone()], culprit_portable_roster::engine_ids::POSTGRES));
    assert_eq!(tile(&d, TileKey::Now).status, TileStatus::Good);
    idle.transaction_ms = Some(720_000.0);
    with_now(profile, &mut d, &live(vec![idle], culprit_portable_roster::engine_ids::POSTGRES));
    assert_eq!(tile(&d, TileKey::Now).status, TileStatus::Watch);
    assert!(tile(&d, TileKey::Now).takeaway.contains("transaction opened"));
}

#[test]
fn mariadb_is_called_mariadb() {
    let mut r = report("mysql-demo");
    r.snapshot.server.product = "MariaDB 11.8.9".into();
    assert_eq!(
        {
            let server: &culprit_model::ServerInfo = &r.snapshot.server;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
            let owner = roster.require(&server.engine).unwrap();
            culprit_checks::views::dashboard::family_in(server, owner.spec())
        },
        "MariaDB"
    );
    r.snapshot.workload = None;
    r.snapshot.waits.clear();
    r.snapshot.server.missing.push(culprit_model::MissingCapability {
        action: None,
        capability: culprit_model::Capability::PerformanceSchema,
        reason: culprit_model::LocalizedText::raw("performance_schema is OFF on this server."),
        fix: Some(culprit_model::LocalizedText::raw(
            "Set performance_schema=ON in the server configuration and restart.",
        )),
    });
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let waits = tile(&d, TileKey::Waits);
    assert_eq!(waits.status, TileStatus::Unavailable);
    assert!(waits.takeaway.starts_with("MariaDB isn't counting waits"), "{}", waits.takeaway);
    let stats = tile(&d, TileKey::Statistics);
    assert_eq!(stats.status, TileStatus::Bad);
    assert!(stats.takeaway.contains("performance_schema is OFF"), "{}", stats.takeaway);
}

#[test]
fn unrelated_product_text_does_not_change_the_engine_family() {
    let mut r = report("pg-demo");
    r.snapshot.server.product = "PostgreSQL test build with mariadb migration helpers".into();
    assert_eq!(
        {
            let server: &culprit_model::ServerInfo = &r.snapshot.server;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
            let owner = roster.require(&server.engine).unwrap();
            culprit_checks::views::dashboard::family_in(server, owner.spec())
        },
        "PostgreSQL"
    );
}

#[test]
fn slow_log_lock_time_is_not_called_where_time_goes() {
    // MariaDB without performance_schema: the slow query log keeps only each statement's lock time.
    let mut r = report("mysql-demo");
    r.snapshot.server.product = "MariaDB 10.5.29".into();
    r.snapshot.server.capabilities.retain(|c| *c != culprit_model::Capability::PerformanceSchema);
    let workload = r.snapshot.workload.as_mut().expect("workload");
    workload.kind = Some(culprit_model::WorkloadKind::SlowLog);
    workload.source = "slow query log".into();
    workload.windowed = true;
    r.snapshot.waits = vec![culprit_core::WaitStat {
        mechanism: None,
        category: "Lock".into(),
        wait_type: Some("lock time".into()),
        wait_ms: Some(9.0),
        tasks: None,
    }];
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let waits = tile(&d, TileKey::Waits);
    assert!(waits.takeaway.starts_with("MariaDB logged 9 ms of native lock time"), "{}", waits.takeaway);
    assert!(!waits.takeaway.contains("Most time goes to"), "{}", waits.takeaway);
    assert!(!waits.takeaway.contains('%'), "{}", waits.takeaway);
    assert_eq!(waits.status, TileStatus::Info, "a native lock timer alone establishes no pressure grade");
}

#[test]
fn storage_connections_replication_and_failures_say_what_they_saw() {
    use culprit_core::signals::QueryCosts;
    use culprit_model::{
        FileKind,
        resources::{FileIo, Replica, ReplicaRole},
    };
    let mut r = report("pg-demo");
    // Nothing collected: a tile names the engine's reason only when the scan proves it, otherwise what's missing.
    if let Some(p) = r.snapshot.pressure.as_mut() {
        p.files.clear();
        p.replicas.clear();
    }
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert_eq!(tile(&d, TileKey::Storage).takeaway, "This scan has no storage timings.");
    assert!(tile(&d, TileKey::Failures).takeaway.contains("doesn't count failed runs"));
    r.snapshot.settings.retain(|s| s.name != "track_io_timing");
    r.snapshot.settings.push(culprit_model::catalog::Setting {
        name: "track_io_timing".into(),
        value: "off".into(),
        default_value: Some("off".into()),
        scope: "server".into(),
    });
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    assert!(tile(&d, TileKey::Storage).takeaway.contains("track_io_timing"), "{}", tile(&d, TileKey::Storage).takeaway);

    // A slow WAL, a lagging replica and an inactive slot, as a scan would collect them.
    let p = r.snapshot.pressure.get_or_insert_with(Default::default);
    p.uptime_hours = Some(48.0);
    p.files = vec![
        FileIo {
            context: culprit_model::resources::FileIoContext::STORAGE,
            name: "relation".into(),
            name_token: None,
            kind: FileKind::Data,
            database: None,
            reads: 50_000.0,
            read_ms: Some(50_000.0 * 0.4),
            read_bytes: None,
            writes: 0.0,
            write_ms: None,
            write_bytes: None,
            // PostgreSQL 16 and later read pg_stat_io: the whole server's.
            scope: Some(culprit_model::resources::FileScope::Server),
            stats_reset: None,
            queued_read_ms: None,
            queued_write_ms: None,
            logical_size: None,
            maximum_size: None,
            write_operation: None,
        },
        FileIo {
            context: culprit_model::resources::FileIoContext::STORAGE,
            name: "wal".into(),
            name_token: None,
            kind: FileKind::Log,
            database: None,
            reads: 0.0,
            read_ms: None,
            read_bytes: None,
            writes: 20_000.0,
            write_ms: Some(20_000.0 * 40.0),
            write_bytes: None,
            scope: Some(culprit_model::resources::FileScope::Server),
            stats_reset: None,
            queued_read_ms: None,
            queued_write_ms: None,
            logical_size: None,
            maximum_size: None,
            write_operation: Some(culprit_model::resources::FileWriteOperation::Flush),
        },
    ];
    p.replicas = vec![Replica {
        name: "standby-1".into(),
        role: ReplicaRole::Replica,
        state: Some("streaming".into()),
        sync: Some("async".into()),
        lag_seconds: Some(90.0),
        lag_bytes: None,
        unsent_bytes: None,
        error: None,
        ..Replica::new("", ReplicaRole::Replica)
    }];
    r = {
        let snapshot = r.snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let storage = tile(&d, TileKey::Storage);
    assert_eq!(
        storage.items.first().map(|i| i.label.as_str()),
        Some("WAL (whole server)"),
        "the slowest file first, with its scope"
    );
    assert_eq!(storage.items[0].status, Some(TileStatus::Info), "a shared historical average is context");
    assert!(storage.metric("log-write-ms").is_some());
    let replication = tile(&d, TileKey::Replication);
    assert_eq!(replication.items[0].status, Some(TileStatus::Watch), "90 s behind");
    assert!(replication.items[0].value.as_deref().is_some_and(|v| v.contains("behind")));

    // Engines that count unfinished runs: the tile ranks statements by how often they don't finish.
    let mut m = report("mysql-demo");
    let w = m.snapshot.workload.as_mut().expect("workload");
    // Only the planted counts: the demo report carries its own.
    for q in w.queries.iter_mut() {
        q.costs = None;
    }
    let q = &mut w.queries[0];
    q.executions = 100.0;
    q.costs = Some(QueryCosts {
        base: culprit_model::workload::QueryCosts { failed: Some(30.0), ..Default::default() },
        ..Default::default()
    });
    m = {
        let snapshot = m.snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let d = {
        let report: &culprit_core::Report = &m;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let failures = tile(&d, TileKey::Failures);
    assert_eq!(failures.items.len(), 1);
    assert_eq!(failures.items[0].value.as_deref(), Some("30% of runs"));
    assert_eq!(failures.items[0].status, Some(TileStatus::Info), "a historical ratio alone cannot become red");
    m.snapshot.workload.as_mut().unwrap().queries[0].costs.as_mut().unwrap().top_error =
        Some("1205 lock wait timeout".into());
    m = {
        let snapshot = m.snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(
        matches!(
            tile(
                &{
                    let report: &culprit_core::Report = &m;
                    let roster =
                        culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                            .unwrap();
                    let owner = roster.require(&report.snapshot.server.engine).unwrap();
                    culprit_core::analysis::dashboard_in(
                        report,
                        culprit_model::engine_access::EngineAccess::admitted(owner),
                        culprit_core::CheckEngines::Admitted(&roster).plans(),
                    )
                    .unwrap()
                },
                TileKey::Failures
            )
            .items[0]
                .status,
            Some(TileStatus::Watch | TileStatus::Bad)
        ),
        "recent failures retain the assessed warning"
    );
    for t in &d.tiles {
        assert!(t.takeaway.ends_with('.'), "{:?}: {}", t.key, t.takeaway);
    }
}

#[test]
fn the_top_share_is_the_same_number_as_the_findings_summary() {
    for name in ["mssql-demo", "pg-demo", "mysql-demo", "mariadb-demo"] {
        let r = report(name);
        let d = {
            let report: &culprit_core::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            let owner = roster.require(&report.snapshot.server.engine).unwrap();
            culprit_core::analysis::dashboard_in(
                report,
                culprit_model::engine_access::EngineAccess::admitted(owner),
                culprit_core::CheckEngines::Admitted(&roster).plans(),
            )
            .unwrap()
        };
        let takeaway = &tile(&d, TileKey::Findings).takeaway;
        // Recompute the summary from the same findings: both must name the same share.
        let summary = {
            let snapshot: &culprit_core::SnapshotDraft = &r.snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::summarize_in(
                snapshot,
                &r.findings,
                culprit_model::engine_access::EngineAccess::admitted(owner),
            )
        };
        if let Some(share) = summary.top_share.filter(|s| *s >= 0.05) {
            let text = culprit_model::format::percent(share);
            assert!(takeaway.contains(&text), "{name}: dashboard '{takeaway}' vs summary {text}");
            assert!(summary.headline.contains(&text), "{name}: {}", summary.headline);
        }
    }
}

#[test]
fn healthy_signals_are_shown_before_ungraded_ones() {
    // As on an Azure SQL database: more ungraded counters than the tile has squares, and a few healthy signals.
    let mut r = report("mssql-demo");
    let p = r.snapshot.pressure.get_or_insert_with(Default::default);
    p.signals.clear();
    for n in 0..9 {
        p.signals.push(culprit_model::resources::Signal::new(
            &format!("counter-{n}"),
            format!("Counter {n}"),
            1.0,
            culprit_model::resources::SignalUnit::Count,
            culprit_model::waits::SignalScope::SinceStartup,
        ));
    }
    for n in 0..3 {
        let mut s = culprit_model::resources::Signal::new(
            &format!("healthy-{n}"),
            format!("Healthy {n}"),
            1.0,
            culprit_model::resources::SignalUnit::Count,
            culprit_model::waits::SignalScope::SinceStartup,
        );
        s.status = culprit_model::resources::SignalStatus::Good;
        p.signals.push(s);
    }
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let health = tile(&d, TileKey::Health);
    let shown: Vec<&str> = health
        .items
        .iter()
        .filter(|i| i.id.starts_with("healthy-") || i.id.starts_with("counter-"))
        .map(|i| i.id.as_str())
        .collect();
    assert_eq!(&shown[..3], &["healthy-0", "healthy-1", "healthy-2"], "{shown:?}");
    assert_eq!(health.status, TileStatus::Good);
}

#[test]
fn the_headline_counts_statements_that_stopped_not_findings() {
    // Two findings on one statement that stopped running are one statement: "1 more statement … it".
    let report = report("pg-demo");
    let mut findings = report.findings.clone();
    let id = findings[0].queries.first().expect("a statement").id.clone();
    let mut second = findings[0].clone();
    second.id = culprit_model::FindingId::try_from(format!("{}:second", second.id)).unwrap();
    findings.push(second);
    for f in findings.iter_mut().filter(|f| f.queries.first().is_some_and(|r| r.id == id)) {
        f.inactive = true;
    }
    let headline = {
        let snapshot: &culprit_core::SnapshotDraft = &report.snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::summarize_in(
            snapshot,
            &findings,
            culprit_model::engine_access::EngineAccess::admitted(owner),
        )
    }
    .headline;
    assert!(headline.ends_with(" 1 more statement stopped running: a deploy may have changed it."), "{headline}");

    // A finding that names no statement (an index the optimizer stopped asking for) is counted on its own.
    let mut unnamed = findings[0].clone();
    (unnamed.id, unnamed.queries) = (culprit_model::FindingId::parse("missing-index:unnamed").unwrap(), Vec::new());
    findings.push(unnamed);
    let headline = {
        let snapshot: &culprit_core::SnapshotDraft = &report.snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::summarize_in(
            snapshot,
            &findings,
            culprit_model::engine_access::EngineAccess::admitted(owner),
        )
    }
    .headline;
    assert!(
        headline.ends_with(
            " 1 more statement stopped running, and 1 more finding rests on statements that did: a deploy may have \
             changed them."
        ),
        "{headline}"
    );
}

#[test]
fn postgres_storage_waits_and_plan_counts_keep_their_own_meaning() {
    use culprit_model::{
        FileKind,
        resources::{FileIo, FileScope, FileWriteOperation},
    };
    let mut r = report("pg-demo");
    r.snapshot.server.version = "15.17".into();
    let f = |name: &str, kind, reset: &str| FileIo {
        context: culprit_model::resources::FileIoContext::STORAGE,
        name: name.into(),
        name_token: None,
        kind,
        database: None,
        reads: 2000.0,
        read_ms: Some(1000.0),
        read_bytes: None,
        writes: 2000.0,
        write_ms: Some(6000.0),
        write_bytes: None,
        // As PostgreSQL 15's collector reads them: data from pg_stat_database (this database), WAL from pg_stat_wal.
        scope: Some(if kind == FileKind::Data { FileScope::Database } else { FileScope::Server }),
        stats_reset: Some(reset.into()),
        queued_read_ms: None,
        queued_write_ms: None,
        logical_size: None,
        maximum_size: None,
        write_operation: (kind == FileKind::Log).then_some(FileWriteOperation::Flush),
    };
    r.snapshot.pressure.get_or_insert_with(Default::default).files = vec![
        f("Tables and indexes", FileKind::Data, "2026-10-19T00:00:00Z"),
        f("WAL", FileKind::Log, "2026-10-18T00:00:00Z"),
    ];
    let r = {
        let snapshot = r.snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let files = &r.snapshot.pressure.as_ref().unwrap().files;
    assert_eq!(files[0].scope, Some(FileScope::Database));
    assert_eq!(files[1].scope, Some(FileScope::Server));
    assert_eq!(files[1].write_operation, Some(FileWriteOperation::Flush));
    let d = {
        let report: &culprit_core::Report = &r;
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let owner = roster.require(&report.snapshot.server.engine).unwrap();
        culprit_core::analysis::dashboard_in(
            report,
            culprit_model::engine_access::EngineAccess::admitted(owner),
            culprit_core::CheckEngines::Admitted(&roster).plans(),
        )
        .unwrap()
    };
    let storage = tile(&d, TileKey::Storage);
    let coverage = storage.detail.as_ref().unwrap();
    assert!(coverage.contains("this database") && coverage.contains("whole server"), "{coverage}");
    assert!(coverage.contains("2026-10-19") && coverage.contains("2026-10-18"), "{coverage}");
    assert!(storage.items.iter().any(|i| i.value.as_deref().is_some_and(|v| v.contains("per flush"))));
    let waits = tile(&d, TileKey::Waits);
    let io_ms: f64 = r
        .snapshot
        .waits
        .iter()
        .filter(|wait| wait.category.eq_ignore_ascii_case("io"))
        .filter_map(|wait| wait.measured_wait_ms())
        .sum();
    assert!(waits.metrics.iter().any(|m| m.label == "Recorded category time" && m.value == Some(io_ms)));
    assert!(!waits.detail.as_deref().unwrap_or_default().contains("including CPU and unclassified time"));
    assert!(!r.snapshot.waits.iter().any(|wait| wait.category.eq_ignore_ascii_case("other")));
    assert!(tile(&d, TileKey::Plans).detail.as_deref().unwrap().contains("past or one-off"));
    assert!(tile(&d, TileKey::Statistics).metrics.iter().any(|m| m.label == "All queries with plans"));
}

#[test]
fn saved_postgres_io_that_exceeds_execution_time_is_not_an_exclusive_share() {
    use culprit_core::WaitStat;
    use culprit_model::Capability;
    let mut s = report("pg-demo").snapshot;
    let w = s.workload.as_mut().unwrap();
    w.queries.truncate(1);
    w.total_time_ms = 100.0;
    w.queries[0].total_time_ms = 100.0;
    w.queries[0].mean_time_ms = 100.0 / w.queries[0].executions;
    w.queries[0].waits = vec![WaitStat {
        mechanism: None,
        category: "IO".into(),
        wait_type: Some("data file reads and writes".into()),
        wait_ms: Some(150.0),
        tasks: None,
    }];
    s.waits = w.queries[0].waits.clone();
    if !s.server.capabilities.contains(&Capability::WaitStats) {
        s.server.capabilities.push(Capability::WaitStats);
    }
    let r = {
        let snapshot = s;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert_eq!(r.snapshot.waits.len(), 1);
    assert_eq!(r.snapshot.waits[0].wait_ms, Some(150.0));
    assert!(r.snapshot.server.capabilities.contains(&Capability::WaitStats));
    assert_eq!(r.snapshot.workload.as_ref().unwrap().total_time_ms, 100.0);
    assert_eq!(r.snapshot.workload.as_ref().unwrap().queries[0].waits[0].wait_ms, Some(150.0));
    assert!(
        !r.snapshot
            .notes
            .iter()
            .any(|n| n.collector == "waits" && n.message.text().contains("exceeds statement execution time"))
    );
}
