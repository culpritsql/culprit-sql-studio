#![cfg(feature = "postgres")]

use super::*;
use culprit_core::PlanHistory;
use culprit_evidence::original_projection::analysis::apply_executable_fix_policy;
use culprit_model::derived_diagnosis::{CollectedAnalysisLimit, CollectedAnalysisLimitation, LimitedPart};
use culprit_model::workload::PlanHistoryKind;

#[test]
fn missing_prerequisites_withhold_current_and_retained_plan_sql_after_native_annotation() {
    let plan = crate::fixture_admission::parse_native_plan_fixture(
        include_str!("../../tests/insights/pg-heap-fetches.json"),
        culprit_portable_roster::engine_ids::POSTGRES,
    )
    .unwrap();
    let native = serde_json::to_value(&plan.root).unwrap();
    let insight =
        plan.insights.as_ref().unwrap().items.iter().find(|insight| insight.rule.as_str() == "heap-fetches").unwrap();
    assert!(
        crate::fixture_admission::granted_advice(plan.engine_id(), insight.fix_sql.as_ref())
            .is_some_and(|sql| sql.starts_with("VACUUM"))
    );
    let original_fix = insight.fix.clone();
    let original_verify = insight.verify.clone();
    let scan: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
    let mut workload = scan.workload.unwrap();
    workload.queries.truncate(1);
    let query = &mut workload.queries[0];
    assert!(query.executions > 1.0);
    query.plan = Some(plan.clone());
    query.plan_history = Some(PlanHistory {
        source: culprit_model::LocalizedText::engine("retained-native-plan"),
        kind: PlanHistoryKind::Cache,
        note: culprit_model::LocalizedText::engine(String::new()),
        captured_plan_id: Some("native-retained-plan".into()),
        captured_plan: Some(plan),
    });
    let mut resource_gap =
        vec![CollectedAnalysisLimitation::new(None, CollectedAnalysisLimit::MissingResourceMeasurements)];
    let measured = serde_json::to_value(&workload).unwrap();
    apply_executable_fix_policy(
        std::iter::empty::<&mut culprit_model::finding::Finding>(),
        Some(&mut workload),
        &mut resource_gap,
    );
    assert_eq!(serde_json::to_value(&workload).unwrap(), measured);
    assert_eq!(resource_gap.len(), 1);

    let mut limitations = vec![CollectedAnalysisLimitation::new(None, CollectedAnalysisLimit::MissingSchema)];
    apply_executable_fix_policy(
        std::iter::empty::<&mut culprit_model::finding::Finding>(),
        Some(&mut workload),
        &mut limitations,
    );
    assert_eq!(limitations.len(), 2, "one withheld-fix receipt covers both native plan slots");
    let query = &workload.queries[0];
    for plan in query.plan.iter().chain(query.plan_history.as_ref().unwrap().captured_plan.iter()) {
        assert_eq!(serde_json::to_value(&plan.root).unwrap(), native);
        let insight = plan
            .insights
            .as_ref()
            .unwrap()
            .items
            .iter()
            .find(|insight| insight.rule.as_str() == "heap-fetches")
            .unwrap();
        assert!(insight.fix_sql.is_none());
        assert_eq!(insight.fix, original_fix);
        assert_eq!(insight.verify, original_verify);
    }
    assert!(limitations.iter().any(|limit| limit.about == Some(LimitedPart::Query(query.id.clone()))
        && limit.reason == CollectedAnalysisLimit::ExecutableFixPrerequisitesUnknown));
}
