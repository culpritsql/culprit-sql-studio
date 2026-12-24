//! When a plan is marked as maintenance, and when its statement is too old to miss a table.
use super::*;
use culprit_check_kit::{
    engine_policy::{EngineAnalysisPolicy, PlanAnalysisPolicy, StatisticsMaintenance},
    test_support::{
        ScanFixture, plan_of,
        profile::{ID, PROFILE},
        step,
    },
};
use culprit_model::{EngineId, plan::NodeKind};

/// Only the engine that made the plan can say what its statement does.
#[test]
fn a_plan_is_marked_as_maintenance_by_its_own_engine() {
    static RULES: PlanAnalysisPolicy = PlanAnalysisPolicy {
        statistics_maintenance: |statement| {
            statement
                .starts_with("REFRESH")
                .then_some(StatisticsMaintenance { operation: "Refresh", target: "app.orders".into() })
        },
        ..PlanAnalysisPolicy::DEFAULT
    };
    static POLICY: EngineAnalysisPolicy =
        EngineAnalysisPolicy { plan: &RULES, ..EngineAnalysisPolicy::default_for(PROFILE.id) };
    let policy = ScanFixture::healthy().admit().engine().plan_policy();
    let policies = AnalysisPolicies::new([&POLICY]).unwrap();
    let marked = |engine: EngineId, statement: &str| {
        let mut plan = plan_of(engine, step(NodeKind::Scan, 1.0), "app", "orders");
        plan.facts.statistics_maintenance = Some("Earlier".into());
        mark_statistics_maintenance(&mut plan, statement, policy, &policies);
        (plan.facts.statistics_maintenance.clone(), plan.props.contains_key(STATISTICS_MAINTENANCE))
    };
    assert_eq!(marked(ID, "REFRESH STATISTICS"), (Some("Refresh".into()), true));
    assert_eq!(marked(ID, "SELECT 1"), (None, false));
    let other = EngineId::from_static("fixture-other");
    assert_eq!(marked(other, "REFRESH STATISTICS"), (Some("Earlier".into()), false));
}

/// A table may have been dropped since a statement last ran, once that is a full day ago.
#[test]
fn a_statement_is_too_old_for_the_catalog_after_a_day() {
    let old = |last_seen: &str| {
        let fixture = ScanFixture::healthy()
            .query("q", "SELECT id FROM app.orders", |query| {
                query.first_seen = Some(ScanFixture::WINDOW_START.into());
                query.last_seen = Some(last_seen.into());
            })
            .admit();
        let workload = fixture.base().fields().workload.as_ref().unwrap();
        stopped_for_catalog(workload, &workload.queries[0], true)
    };
    assert!(old("2026-10-10T12:00:00Z"));
    assert!(!old("2026-10-10T12:00:01Z"));
}
