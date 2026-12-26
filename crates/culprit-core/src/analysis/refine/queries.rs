//! Core fixture tests for portable query refinement rules in `culprit_checks::refine::queries`.

use super::{RefineFixture, Severity, SubjectKind, support};
use culprit_checks::refine::RefinePolicy::Queries as Rule;
use culprit_checks::refine::queries::Policy;
use culprit_model::finding::FindingRole;

#[cfg(test)]
mod scope_tests {
    use super::{FindingRole, Policy, RefineFixture, Rule, Severity, SubjectKind, support};
    use crate::SnapshotDraft as Snapshot;
    use culprit_model::finding::QueryRef;
    use culprit_model::workload::RuntimePopulationCatalog;
    use culprit_mssql::workload_advice::TuningAdvice;
    use culprit_mssql_portable::reports::tuning::QueryStoreScope;

    #[test]
    fn a_native_recommendation_does_not_absorb_another_population_timeline_or_heavy_query() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        snapshot.workload.as_mut().unwrap().population_catalog = Some(RuntimePopulationCatalog {
            membership: culprit_model::workload::RuntimePopulationMembership::NativeCatalog,
            source: culprit_mssql::read_sources::query_store::QUERY_STORE.id.into(),
            partitioned: false,
            requires_selection: false,
            populations: Vec::new(),
        });
        snapshot.mssql_mut().unwrap().tuning =
            Some(TuningAdvice { plan_scope: QueryStoreScope::Local, ..Default::default() });
        let query = &snapshot.queries()[0];
        let mut native = support::finding(
            "tuning-advice",
            "force",
            culprit_model::finding::Category::Queries,
            support::subject(SubjectKind::Query, &query.id),
        );
        native.queries = vec![QueryRef { id: query.id.clone(), plan_node: None, note: None }];
        native.facts.recommended_plan =
            Some(culprit_model::finding::FindingPlanRecommendation { plan: "8".into(), cpu_saved_share: Some(0.8) });
        native.impact.db_time_share = Some(0.9);
        native.severity = Severity::Medium;
        let mut timeline = native.clone();
        timeline.id = culprit_model::FindingId::parse("regression:original").expect("valid fixture identifier");
        timeline.check = culprit_model::CheckId::parse("regression").expect("valid fixture identifier");
        timeline.facts.refine_role = Some(FindingRole::Regression);
        timeline.facts.recommended_plan = None;
        let mut heavy = timeline.clone();
        heavy.id = culprit_model::FindingId::parse("heavy-query:original").expect("valid fixture identifier");
        heavy.check = culprit_model::CheckId::parse("heavy-query").expect("valid fixture identifier");
        heavy.facts.refine_role = Some(FindingRole::HeavyQuery);
        heavy.facts.explains_elapsed_time = None;
        heavy.impact.db_time_share = Some(0.1);
        let stories = vec![native.clone(), timeline];
        let causes = vec![native, heavy];
        for (scope, should_join) in [(QueryStoreScope::Unknown, false), (QueryStoreScope::Local, true)] {
            snapshot.mssql_mut().unwrap().tuning.as_mut().unwrap().plan_scope = scope;
            let mut findings = stories.clone();
            let trace = Rule(Policy::PlanStory).refine_fixture_traced(&snapshot, &mut findings);
            assert_eq!(!trace.is_empty(), should_join);
            // An independent measured regression can legitimately explain the heavy query. Keep it out of this
            // second assertion, which exercises whether the native recommendation itself may explain that cost.
            let mut findings = causes.clone();
            culprit_checks::refine::RefinePolicy::Coverage(culprit_checks::refine::coverage::Policy::Heavy)
                .refine_fixture(&snapshot, &mut findings);
            assert_eq!(findings.iter().any(|finding| finding.check == "heavy-query"), !should_join);
        }
    }
}
