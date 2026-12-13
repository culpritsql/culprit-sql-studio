//! Core fixture tests for portable query refinement rules in `culprit_checks::refine::queries`.

use super::{Finding, PolicyRule, RefineFixture, Severity, SubjectKind, support, with_context};
use crate::SnapshotDraft as Snapshot;
use culprit_checks::refine::RefinePolicy;
pub(super) use culprit_checks::refine::queries::{Policy, add_metrics};
use culprit_model::finding::{FindingPlanChange, FindingRole};
use culprit_model::key;

#[allow(non_snake_case)]
pub(super) fn Rule(policy: Policy) -> PolicyRule {
    PolicyRule(RefinePolicy::Queries(policy))
}

fn timeline(
    s: &Snapshot,
    source: &Finding,
    named: bool,
    access: culprit_model::engine_access::EngineAccess,
) -> Option<String> {
    with_context(s, access.profile(), Some(access), None, |cx| {
        culprit_checks::refine::queries::timeline(cx, source, named)
    })
}

#[cfg(test)]
mod tests {
    use super::{SubjectKind, add_metrics, key, support};
    use culprit_model::finding::Category;
    use culprit_model::{Metric, Unit};

    #[test]
    fn merged_metrics_keep_distinct_keys_even_when_their_labels_match() {
        let subject = support::subject(SubjectKind::Query, "q1");
        let mut target = support::finding("temp-spill", "q1", Category::Queries, subject.clone());
        target.metrics = vec![Metric::new("Same label", 1.0, Unit::Count).keyed("first")];
        let mut source = support::finding("big-result", "q1", Category::Queries, subject);
        source.metrics = vec![
            Metric::new("Same label", 2.0, Unit::Count).keyed("second"),
            Metric::new("Renamed label", 3.0, Unit::Count).keyed("first"),
            Metric::new("Same label", 4.0, Unit::Count),
        ];
        add_metrics(&mut target, &source);
        assert_eq!(target.metrics.iter().map(|metric| metric.value).collect::<Vec<_>>(), [1.0, 2.0, 4.0]);
    }

    // Metrics keep their declared identity independently of their translated labels.
    #[test]
    fn translated_metrics_keep_their_units_and_native_keys() {
        culprit_model::i18n::scope("fr", || {
            let subject = support::subject(SubjectKind::Query, "q1");
            let mut source = support::finding("big-result", "q1", Category::Queries, subject.clone());
            source.metrics = vec![
                Metric::said(key!("common.metric.runs"), 30.0, Unit::Count),
                Metric::new("Lignes par exécution", 5.0, Unit::Rows),
            ];
            assert_ne!(source.metrics[0].label, "Runs");
            let mut target = support::finding("temp-spill", "q1", Category::Queries, subject);
            add_metrics(&mut target, &source);
            assert_eq!(target.metrics.len(), 2);
            assert!(target.metrics[0].is(key!("common.metric.runs")));
            assert_eq!(target.metrics[0].unit, Unit::Count);
            assert_eq!(target.metrics[1].label, "Lignes par exécution");
        });
    }
}

#[cfg(test)]
mod scope_tests {
    use super::{
        FindingPlanChange, FindingRole, Policy, RefineFixture, Rule, Severity, SubjectKind, support, timeline,
    };
    use crate::SnapshotDraft as Snapshot;
    use culprit_model::finding::{PlanTimelineWording, QueryRef};
    use culprit_model::workload::RuntimePopulationCatalog;
    use culprit_mssql::workload_advice::TuningAdvice;
    use culprit_mssql_portable::reports::tuning::QueryStoreScope;

    #[test]
    fn plan_story_consumes_only_narration_for_the_same_query_and_plan_change() {
        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let access =
            culprit_model::engine_access::EngineAccess::admitted(roster.require(&snapshot.server.engine).unwrap());
        let query = &snapshot.queries()[0].id;
        let mut finding = support::finding(
            "extension-regression",
            query,
            culprit_model::finding::Category::Queries,
            support::subject(SubjectKind::Query, query),
        );
        finding.queries = vec![QueryRef { id: query.clone(), plan_node: None, note: None }];
        finding.facts.refine_role = Some(FindingRole::PlanRegression);
        let change = FindingPlanChange { from: "8".into(), to: "47".into() };
        finding.facts.plan_change = Some(change.clone());
        assert!(timeline(&snapshot, &finding, false, access).is_none());
        finding.facts.plan_timeline = Some(PlanTimelineWording {
            query: query.clone(),
            change,
            single_query: "This query changed plans.".into(),
            named_query: "The named query changed plans.".into(),
        });
        assert_eq!(timeline(&snapshot, &finding, true, access).as_deref(), Some("The named query changed plans."));
        finding.facts.plan_change.as_mut().unwrap().to = "54".into();
        assert!(timeline(&snapshot, &finding, true, access).is_none());
    }

    #[test]
    fn a_native_recommendation_does_not_absorb_another_population_timeline_or_heavy_query() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        snapshot.workload.as_mut().unwrap().population_catalog = Some(RuntimePopulationCatalog {
            membership: culprit_model::workload::RuntimePopulationMembership::NativeCatalog,
            source: crate::source_id::QUERY_STORE.into(),
            partitioned: false,
            requires_selection: false,
            populations: Vec::new(),
        });
        snapshot.tuning = Some(TuningAdvice { plan_scope: QueryStoreScope::Local, ..Default::default() });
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
            snapshot.tuning.as_mut().unwrap().plan_scope = scope;
            let mut findings = stories.clone();
            let trace = Rule(Policy::PlanStory).refine_fixture_traced(&snapshot, &mut findings);
            assert_eq!(!trace.is_empty(), should_join);
            // An independent measured regression can legitimately explain the heavy query. Keep it out of this
            // second assertion, which exercises whether the native recommendation itself may explain that cost.
            let mut findings = causes.clone();
            super::super::coverage::Rule(super::super::coverage::Policy::Heavy)
                .refine_fixture(&snapshot, &mut findings);
            assert_eq!(findings.iter().any(|finding| finding.check == "heavy-query"), !should_join);
        }
    }

    #[test]
    fn timeline_merge_keeps_recorded_verify_messages_aligned_r44b_m4() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        snapshot.workload.as_mut().unwrap().population_catalog = Some(RuntimePopulationCatalog {
            membership: culprit_model::workload::RuntimePopulationMembership::NativeCatalog,
            source: crate::source_id::QUERY_STORE.into(),
            partitioned: false,
            requires_selection: false,
            populations: Vec::new(),
        });
        snapshot.tuning = Some(TuningAdvice { plan_scope: QueryStoreScope::Local, ..Default::default() });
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
        native.verify = vec!["Confirm the forced plan stays active.".into()];

        let mut timeline = native.clone();
        timeline.id = culprit_model::FindingId::parse("regression:original").expect("valid fixture identifier");
        timeline.check = culprit_model::CheckId::parse("regression").expect("valid fixture identifier");
        timeline.facts.refine_role = Some(FindingRole::Regression);
        timeline.facts.recommended_plan = None;
        let recorded_verify = culprit_model::message!("check.deadlocks.counter.verify");
        timeline.verify = vec![recorded_verify.render()];
        timeline.facts.base.messages.verify = vec![recorded_verify];

        let mut findings = vec![native, timeline];
        Rule(Policy::PlanStory).refine_fixture(&snapshot, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].verify.len(), 2);
        assert_eq!(findings[0].facts.base.messages.verify.len(), 2, "recorded verify must align with target verify");
        assert_eq!(findings[0].facts.base.messages.verify[0].render(), findings[0].verify[0]);
        assert_eq!(findings[0].facts.base.messages.verify[1].render(), findings[0].verify[1]);
    }
}
