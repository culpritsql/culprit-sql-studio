//! What last-actual-plans says, word for word: its messages come from locales/en.json.

use crate::check_analysis::pins::{fixture, info, pin, pin_text, run, set};

#[test]
fn last_actual_plans_says_what_each_setting_keeps() {
    pin_text(
        "last_actual_plans_info",
        &info("last-actual-plans"),
        r#"title: Actual plans without re-running queries
description: SQL Server 2019+ can keep each query's last actual plan (LAST_QUERY_PLAN_STATS) and report live per-operator progress (LIGHTWEIGHT_QUERY_PROFILING)."#,
    );
    // A server you manage: the trace flag is one more way to keep actual plans.
    let s = fixture("mssql-demo.json");
    pin(
        "last_actual_plans_managed_here",
        &s.server.engine,
        &run("last-actual-plans", &s),
        r#"id: last-actual-plans:last-query-plan-stats · Low · High · score 4.8 · share None
title: LAST_QUERY_PLAN_STATS is off for this database
summary: With LAST_QUERY_PLAN_STATS on, SQL Server can keep the real row counts and timings of an eligible cached query's most recent run. Complex or resource-intensive queries can then show where they actually spent their time, operator by operator, without running them again. Simple transactional queries may retain only the root operator; plans that aren't cached or have been evicted retain no last-run data. Without retained runtime data, the saved estimated plan cannot confirm a row misestimate. (Trace flag 2451 turns the same on for the whole server; if it is set, actual plans are kept already.)
impact: Diagnostics
fix: Turn it on for this database.
sql: ALTER DATABASE SCOPED CONFIGURATION SET LAST_QUERY_PLAN_STATS = ON;
cost: Uses SQL Server's lightweight profiling to keep a little runtime data per cached plan: a small CPU overhead on very busy servers.
verify: Let the workload run, re-scan, then open a complex or resource-intensive query in Queries and pick "Last run" when available: the diagram shows the rows and timings SQL Server retained. A simple query may have only a root operator, and an uncached or evicted plan has no last-run data."#,
    );
    // Azure SQL Database has no trace flags; live progress turned off too.
    let mut s = fixture("mssql-demo.json");
    {
        let server = &mut s.server;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
        let owner = roster.require(&server.engine).unwrap();
        server.set_platform_in(Some(culprit_model::platform::Platform::AzureSqlDatabase), owner).unwrap()
    };
    set(&mut s, "LIGHTWEIGHT_QUERY_PROFILING", "OFF");
    pin(
        "last_actual_plans_azure",
        &s.server.engine,
        &run("last-actual-plans", &s),
        r#"id: last-actual-plans:last-query-plan-stats · Low · High · score 4.8 · share None
title: LAST_QUERY_PLAN_STATS is off for this database
summary: With LAST_QUERY_PLAN_STATS on, SQL Server can keep the real row counts and timings of an eligible cached query's most recent run. Complex or resource-intensive queries can then show where they actually spent their time, operator by operator, without running them again. Simple transactional queries may retain only the root operator; plans that aren't cached or have been evicted retain no last-run data. Without retained runtime data, the saved estimated plan cannot confirm a row misestimate.
impact: Diagnostics
fix: Turn it on for this database.
sql: ALTER DATABASE SCOPED CONFIGURATION SET LAST_QUERY_PLAN_STATS = ON;
cost: Uses SQL Server's lightweight profiling to keep a little runtime data per cached plan: a small CPU overhead on very busy servers.
verify: Let the workload run, re-scan, then open a complex or resource-intensive query in Queries and pick "Last run" when available: the diagram shows the rows and timings SQL Server retained. A simple query may have only a root operator, and an uncached or evicted plan has no last-run data.

id: last-actual-plans:lightweight-query-profiling · Low · High · score 4.8 · share None
title: Live progress of running queries is turned off
summary: LIGHTWEIGHT_QUERY_PROFILING is off for this database, so SQL Server doesn't count rows per operator while a query runs. Live can show how long a statement has been running, but not how far along each step is or which step is slow right now.
impact: Diagnostics
fix: Turn it back on (it is on by default since SQL Server 2019).
sql: ALTER DATABASE SCOPED CONFIGURATION SET LIGHTWEIGHT_QUERY_PROFILING = ON;
cost: SQL Server's default; designed to run all the time.
verify: Open Live while a long query runs: its row expands into per-operator progress."#,
    );
}

mod last_actual_plans {
    use culprit_core::SnapshotDraft as Snapshot;

    fn snapshot(name: &str) -> Snapshot {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../fixtures/{name}"));
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn explains_what_last_query_plan_stats_unlocks() {
        let s = snapshot("mssql-demo.json");
        let found = crate::check_analysis::run("last-actual-plans", &s);
        assert_eq!(found.len(), 1, "the demo has LAST_QUERY_PLAN_STATS off and lightweight profiling on");
        assert_eq!(found[0].id, "last-actual-plans:last-query-plan-stats");
        assert!(
            crate::check_analysis::granted_fix(&s.server.engine, &found[0])
                .unwrap()
                .contains("LAST_QUERY_PLAN_STATS = ON")
        );
        assert!(found[0].summary.contains("Trace flag 2451"), "a server you manage can set it: {}", found[0].summary);
        assert!(found[0].summary.contains("eligible cached"), "{}", found[0].summary);
        assert!(
            found[0].summary.contains("Simple transactional queries may retain only the root operator"),
            "{}",
            found[0].summary
        );
        assert!(found[0].verify[0].contains("when available"), "{:?}", found[0].verify);
        assert!(found[0].verify[0].contains("uncached or evicted"), "{:?}", found[0].verify);
        assert!(crate::check_analysis::run("last-actual-plans", &snapshot("postgres-demo.json")).is_empty());
    }

    // Azure SQL Database has no trace flags: the finding doesn't point at one.
    #[test]
    fn a_trace_flag_is_mentioned_only_where_one_can_be_set() {
        let mut s = snapshot("mssql-demo.json");
        s.server.platform = Some(culprit_model::platform::Platform::AzureSqlDatabase);
        let found = crate::check_analysis::run("last-actual-plans", &s);
        assert!(!found[0].summary.contains("Trace flag"), "{}", found[0].summary);
        assert!(
            crate::check_analysis::granted_fix(&s.server.engine, &found[0])
                .unwrap()
                .contains("LAST_QUERY_PLAN_STATS = ON")
        );
    }
}
