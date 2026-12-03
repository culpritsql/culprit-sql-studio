use super::snapshot_with;
use culprit_core::{Capability, Engine, Platform, Pressure, WaitScope, WaitStat};

#[test]
fn wait_periods_keep_recorded_clocks_and_each_engines_missing_data_policy() {
    culprit_core::i18n::scope("en", || {
        for engine in culprit_core::builtin_roster().engines().map(culprit_core::ResolvedEngine::id) {
            let fixture = match engine {
                Engine::Sqlite | Engine::Clickhouse => Engine::Mssql,
                engine => engine,
            };
            let mut snapshot = snapshot_with(fixture);
            snapshot.server.engine = engine;
            {
                let server = &mut snapshot.server;
                let roster = culprit_core::Roster::new([server.engine]).unwrap();
                let owner = roster.require(&server.engine).unwrap();
                server.set_platform_in(None, owner).unwrap()
            };
            snapshot.server.capabilities.clear();
            snapshot.pressure = None;
            let wait =
                WaitStat { mechanism: None, category: "CPU".into(), wait_type: None, wait_ms: 10.0, tasks: None };
            snapshot.waits = vec![wait.clone()];
            let mut workload = snapshot.workload.take().unwrap();
            let assert_source = |snapshot: &_, scope, source: &str| {
                let report = {
                    let snapshot: &culprit_core::Snapshot = snapshot;
                    let roster = culprit_core::Roster::new([snapshot.server.engine]).unwrap();
                    let owner = roster.require(&snapshot.server.engine).unwrap();
                    crate::views::waits::explain_in(snapshot, culprit_core::EngineAccess::admitted(owner))
                }
                .unwrap();
                assert_eq!((report.scope, report.source.as_str()), (scope, source), "{engine:?}");
            };

            match engine {
                Engine::Mssql => {
                    let server = "Server totals since SQL Server started";
                    let database = "Database totals from sys.dm_db_wait_stats";
                    assert_source(&snapshot, WaitScope::SinceStartup, server);
                    {
                        let server = &mut snapshot.server;
                        let roster = culprit_core::Roster::new([server.engine]).unwrap();
                        let owner = roster.require(&server.engine).unwrap();
                        server.set_platform_in(Some(Platform::AzureSqlManagedInstance), owner).unwrap()
                    };
                    snapshot.pressure = Some(Pressure { uptime_hours: Some(0.5), ..Default::default() });
                    assert_source(&snapshot, WaitScope::SinceStartup, &format!("{server} 30 minutes ago"));
                    {
                        let server = &mut snapshot.server;
                        let roster = culprit_core::Roster::new([server.engine]).unwrap();
                        let owner = roster.require(&server.engine).unwrap();
                        server.set_platform_in(Some(Platform::AzureSqlDatabase), owner).unwrap()
                    };
                    assert_source(&snapshot, WaitScope::SinceStartup, &format!("{database} over 30 minutes"));
                    snapshot.pressure = None;
                    assert_source(&snapshot, WaitScope::SinceStartup, database);
                    workload.window_hours = 48.0;
                    workload.queries[0].waits = vec![wait];
                    snapshot.workload = Some(workload);
                    assert_source(&snapshot, WaitScope::Window, "Query Store, last 2 days");
                }
                Engine::Postgres => {
                    let source = "Statement timing from pg_stat_statements";
                    assert_source(&snapshot, WaitScope::Statements, source);
                    workload.window_hours = f64::NAN;
                    snapshot.workload = Some(workload);
                    assert_source(
                        &snapshot,
                        WaitScope::Statements,
                        &format!("{source}, the 1 minute since statistics were reset"),
                    );
                }
                Engine::Mysql => {
                    snapshot.server.product = "MariaDB 11.8.9".into();
                    workload.window_hours = 2.0;
                    snapshot.workload = Some(workload);
                    snapshot.pressure = Some(Pressure { uptime_hours: Some(0.5), ..Default::default() });
                    assert_source(
                        &snapshot,
                        WaitScope::Statements,
                        "Lock time per statement from the slow query log, the last 2 hours",
                    );
                    snapshot.server.capabilities.push(Capability::PerformanceSchema);
                    assert_source(
                        &snapshot,
                        WaitScope::SinceStartup,
                        "performance_schema totals since MariaDB started 30 minutes ago",
                    );
                }
                Engine::Yugabyte | Engine::Sqlite | Engine::Clickhouse => {
                    workload.window_hours = 48.0;
                    workload.queries[0].waits = vec![wait];
                    snapshot.workload = Some(workload);
                    let (scope, source) = match engine {
                        Engine::Yugabyte => {
                            (WaitScope::Statements, "YSQL native metrics in their recorded node/cluster scope")
                        }
                        Engine::Sqlite => (WaitScope::SinceStartup, "SQLite keeps no waits"),
                        Engine::Clickhouse => (
                            WaitScope::Statements,
                            "ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.",
                        ),
                        _ => unreachable!(),
                    };
                    assert_source(&snapshot, scope, source);
                }
            }
        }
    });
}
