//! The labels core gives people, word for word in English: what a scan can read, what a finding asks of them, the
//! dashboard's tiles and a plan's warnings.

use culprit_model::Capability;
use culprit_model::finding::Actionability;
use culprit_model::plan::PlanWarning;
use culprit_model::reports::dashboard::TileKey;

#[test]
fn capabilities_are_said_in_each_engines_words() {
    let label_for: fn(Capability, culprit_model::ResolvedEngine) -> String = Capability::label_for_in;
    let all = [
        (Capability::IntervalHistory, "Query Store"),
        (Capability::PlanCache, "Plan cache statistics"),
        (Capability::StatementStats, "pg_stat_statements"),
        (Capability::PerformanceSchema, "performance_schema statement digests"),
        (Capability::QueryPlans, "Query plans"),
        (Capability::GenericPlans, "Generic plans (PostgreSQL 12+)"),
        (Capability::TableStats, "Table statistics"),
        (Capability::IndexUsage, "Index usage statistics"),
        (Capability::MissingIndexes, "Missing-index suggestions"),
        (Capability::Statistics, "Optimizer statistics"),
        (Capability::WaitStats, "Wait statistics"),
        (Capability::ResourceUsage, "Resource usage"),
        (Capability::Sessions, "Sessions and blocking"),
        (Capability::EstimatedPlans, "Estimated plans (SHOWPLAN)"),
        (Capability::SlowLog, "Slow query log table"),
        (Capability::QueryLog, "Application query log"),
    ];
    for (capability, label) in all {
        assert_eq!(crate::engines::recorded_capability_label(capability), label);
    }
    let roster = culprit_portable_roster::builtin_roster();
    for (engine, estimated) in [
        (culprit_portable_roster::engine_ids::MSSQL, "Estimated plans (SHOWPLAN)"),
        (culprit_portable_roster::engine_ids::POSTGRES, "Estimated plans (EXPLAIN)"),
        (culprit_portable_roster::engine_ids::YUGABYTE, "Estimated plans (EXPLAIN)"),
        (culprit_portable_roster::engine_ids::MYSQL, "Estimated plans (EXPLAIN)"),
        (culprit_portable_roster::engine_ids::SQLITE, "Estimated plans (EXPLAIN QUERY PLAN)"),
        (culprit_portable_roster::engine_ids::CLICKHOUSE, "Estimated plans (EXPLAIN)"),
    ] {
        let owner = roster.require(&engine).unwrap();
        for (capability, ordinary) in all {
            let expected = match capability {
                Capability::EstimatedPlans => estimated,
                Capability::IntervalHistory if engine != culprit_portable_roster::engine_ids::MSSQL => "query-store",
                Capability::StatementStats
                    if engine != culprit_portable_roster::engine_ids::POSTGRES
                        && engine != culprit_portable_roster::engine_ids::YUGABYTE =>
                {
                    "statement-stats"
                }
                Capability::PerformanceSchema if engine != culprit_portable_roster::engine_ids::MYSQL => {
                    "performance-schema"
                }
                _ => ordinary,
            };
            assert_eq!(label_for(capability, owner), expected, "{engine:?}");
        }
    }
}

#[test]
fn terminal_database_history_and_application_logs_have_distinct_capabilities() {
    use culprit_model::WorkloadKind;
    let owner =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::CLICKHOUSE).unwrap();
    let terminal = Capability::TerminalQueryLog;
    let application = Capability::QueryLog;
    assert_eq!(terminal.id(), "terminal-query-log");
    assert_eq!(application.id(), "query-log");
    assert!(terminal.is_workload_source() && application.is_workload_source());
    assert_eq!(terminal.label_for_in(owner), "ClickHouse query log");
    assert_eq!(application.label_for_in(owner), "Application query log");
    assert_eq!(serde_json::to_value(WorkloadKind::TerminalQueryLog).unwrap(), "terminal-query-log");
    assert_eq!(serde_json::to_value(WorkloadKind::QueryLog).unwrap(), "query-log");
    assert!(serde_json::from_str::<Capability>(r#""click-house-query-log""#).is_err());
    assert!(serde_json::from_str::<Capability>(r#""pg-stat-statements""#).is_err());
    assert!(serde_json::from_str::<Capability>(r#""showplan""#).is_err());
    assert!(serde_json::from_str::<WorkloadKind>(r#""click-house-query-log""#).is_err());
}

#[test]
fn what_a_finding_asks_tiles_and_plan_warnings_are_labelled() {
    for (a, label) in [
        (Actionability::NeedsAttention, "Needs attention"),
        (Actionability::OptionalImprovement, "Optional improvement"),
        (Actionability::Information, "Information"),
        (Actionability::History, "History"),
    ] {
        assert_eq!(a.label(), label);
    }
    for (key, label) in [
        (TileKey::DbTime, "Database time"),
        (TileKey::Findings, "Findings"),
        (TileKey::TopQueries, "Top queries"),
        (TileKey::Waits, "Where time goes"),
        (TileKey::Now, "Right now"),
        (TileKey::Health, "Health"),
        (TileKey::Deadlocks, "Deadlocks"),
        (TileKey::Indexes, "Indexes"),
        (TileKey::Plans, "Plans"),
        (TileKey::Statistics, "Query statistics"),
        (TileKey::Storage, "Storage"),
        (TileKey::Connections, "Connections"),
        (TileKey::Replication, "Replication"),
        (TileKey::Failures, "Failing queries"),
    ] {
        assert_eq!(key.label(), label);
    }
    for (w, label) in [
        (PlanWarning::ImplicitConversion, "Implicit conversion"),
        (PlanWarning::Spill, "Spills to disk"),
        (PlanWarning::NoJoinPredicate, "No join predicate"),
        (PlanWarning::MissingStatistics, "Missing statistics"),
        (PlanWarning::MemoryGrant, "Memory grant issue"),
        (PlanWarning::Misestimate, "Row estimate off"),
        (PlanWarning::ResidualPredicate, "Filters after reading"),
    ] {
        assert_eq!(w.label(), label);
    }
}
