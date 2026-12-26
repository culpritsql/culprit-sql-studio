use super::snapshot_with;
use crate::WaitStat;
use culprit_model::{
    Capability, Platform, WaitScope,
    format::{epoch_seconds, iso_from_epoch},
};

#[test]
fn wait_periods_keep_recorded_clocks_and_each_engines_missing_data_policy() {
    culprit_model::i18n::scope("en", || {
        for owner in culprit_portable_roster::builtin_roster().engines() {
            let engine = owner.id();
            let mut snapshot = snapshot_with(engine.clone());
            snapshot.server.set_platform_in(None, owner).unwrap();
            snapshot.server.capabilities.clear();
            snapshot.server.started_at = None;
            let taken_at = epoch_seconds(&snapshot.taken_at).unwrap();
            let half_an_hour_before = Some(iso_from_epoch(taken_at - 1_800.0));
            let wait =
                WaitStat { mechanism: None, category: "CPU".into(), wait_type: None, wait_ms: Some(10.0), tasks: None };
            snapshot.waits = vec![wait.clone()];
            let mut workload = snapshot.workload.take().unwrap();
            let assert_source = |snapshot: &_, scope, source: &str| {
                let report = super::observations(snapshot).unwrap();
                assert_eq!((report.scope, report.source.as_str()), (scope, source), "{engine:?}");
            };

            match engine.as_str() {
                "mssql" => {
                    let server = "Server totals since SQL Server started";
                    let database = "Database totals from sys.dm_db_wait_stats";
                    assert_source(&snapshot, WaitScope::SinceStartup, server);
                    {
                        let server = &mut snapshot.server;
                        let roster =
                            culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
                        let owner = roster.require(&server.engine).unwrap();
                        server.set_platform_in(Some(Platform::AzureSqlManagedInstance), owner).unwrap()
                    };
                    snapshot.server.started_at = half_an_hour_before.clone();
                    assert_source(&snapshot, WaitScope::SinceStartup, &format!("{server} 30 minutes ago"));
                    {
                        let server = &mut snapshot.server;
                        let roster =
                            culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
                        let owner = roster.require(&server.engine).unwrap();
                        server.set_platform_in(Some(Platform::AzureSqlDatabase), owner).unwrap()
                    };
                    assert_source(&snapshot, WaitScope::SinceStartup, &format!("{database} over 30 minutes"));
                    snapshot.server.started_at = None;
                    assert_source(&snapshot, WaitScope::SinceStartup, database);
                    workload.window_hours = Some(48.0);
                    workload.queries[0].waits = vec![wait];
                    snapshot.workload = Some(workload);
                    assert_source(&snapshot, WaitScope::Window, "Query Store, last 2 days");
                }
                "postgres" => {
                    let source = "Statement timing from pg_stat_statements";
                    assert_source(&snapshot, WaitScope::Statements, source);
                    workload.window_hours = None;
                    snapshot.workload = Some(workload);
                    assert_source(&snapshot, WaitScope::Statements, source);
                    snapshot.workload.as_mut().unwrap().window_hours = Some(0.0);
                    assert_source(
                        &snapshot,
                        WaitScope::Statements,
                        &format!("{source}, the 1 minute since statistics were reset"),
                    );
                }
                "mysql" => {
                    snapshot.server.product = "MariaDB 11.8.9".into();
                    workload.window_hours = Some(2.0);
                    snapshot.workload = Some(workload);
                    snapshot.server.started_at = half_an_hour_before.clone();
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
                "yugabyte" | "sqlite" | "clickhouse" => {
                    workload.window_hours = Some(48.0);
                    workload.queries[0].waits = vec![wait];
                    snapshot.workload = Some(workload);
                    let (scope, source) = match engine.as_str() {
                        "yugabyte" => {
                            (WaitScope::Statements, "YSQL native metrics in their recorded node/cluster scope")
                        }
                        "sqlite" => (WaitScope::SinceStartup, "SQLite keeps no waits"),
                        "clickhouse" => (
                            WaitScope::Statements,
                            "ClickHouse reports query duration and work counters without an exclusive wait-time breakdown.",
                        ),
                        _ => unreachable!(),
                    };
                    assert_source(&snapshot, scope, source);
                }
                _ => panic!("missing wait-period pin for {engine}"),
            }
        }
    });
}
