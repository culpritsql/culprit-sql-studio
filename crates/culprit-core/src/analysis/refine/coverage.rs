//! Core fixture tests for portable coverage refinement rules in `culprit_checks::refine::coverage`.

use super::{Finding, FindingCause, RefineFixture, Severity, SubjectKind, lifecycle, support, with_profile};
use crate::SnapshotDraft as Snapshot;
pub(super) use culprit_checks::refine::RefinePolicy::Coverage as Rule;
use culprit_checks::refine::coverage::Decision;
pub(super) use culprit_checks::refine::coverage::Policy;
use culprit_model::finding::{ElapsedTimeExplanation, FindingRole};
use culprit_model::{
    plan::{NodeKind, PlanKind, PlanWarning},
    refinement::RefinementOutcome,
};

fn decide(policy: Policy, s: &Snapshot, findings: &[Finding]) -> Vec<Decision> {
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&s.server.engine).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(owner);
    let plans = culprit_model::CheckEngines::Admitted(&roster).plans();
    with_profile(
        s,
        access.profile(),
        Some(access),
        Some(plans),
        crate::engines::builtin_analysis_policies(),
        None,
        |cx| culprit_checks::refine::coverage::decide(policy, cx, findings),
    )
}

pub(super) fn explained_heavy_query(s: &Snapshot, findings: &mut Vec<Finding>) {
    Rule(Policy::Heavy).refine_fixture(s, findings);
}

#[cfg(test)]
mod tests {
    use super::{
        ElapsedTimeExplanation, Finding, FindingCause, FindingRole, NodeKind, PlanKind, PlanWarning, Policy,
        RefineFixture, RefinementOutcome, Rule, Severity, SubjectKind, decide, lifecycle, support,
    };
    use crate::SnapshotDraft as Snapshot;
    use culprit_model::Fix;
    use culprit_model::finding::{CatalogObjectRef, Category, QueryRef};

    fn snapshot() -> Snapshot {
        let mut s: Snapshot = serde_json::from_str(include_str!("../../../../../fixtures/mssql-demo.json")).unwrap();
        let w = s.workload.as_mut().unwrap();
        w.timeline = None;
        w.window_hours = Some(24.0);
        w.queries.truncate(1);
        let q = &mut w.queries[0];
        q.executions = 100.0;
        q.mean_time_ms = 10_000.0;
        q.total_time_ms = 1_000_000.0;
        q.first_seen = None;
        q.last_seen = None;
        q.trend = None;
        q.costs = None;
        w.total_time_ms = q.total_time_ms;
        s
    }
    fn finding(check: &str, key: &str, query: &str) -> Finding {
        let mut f = support::finding(check, key, Category::Queries, support::subject(SubjectKind::Query, key));
        if check == "plan-insights" {
            f.facts.refine_role = Some(FindingRole::PlanInsights);
            f.facts.explains_elapsed_time = Some(ElapsedTimeExplanation::AtOwnSeverity);
        }
        f.queries = vec![QueryRef { id: query.into(), plan_node: None, note: None }];
        f.impact.db_time_share = Some(1.0);
        f.severity = Severity::High;
        f
    }

    fn spilling_sort_snapshot() -> Snapshot {
        let mut snapshot = snapshot();
        let plan = snapshot.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
        crate::analysis::plan_fixture::edit(plan, |plan| plan.kind = PlanKind::Actual);
        let mut hash = plan.root.clone();
        hash.id = 3;
        hash.kind = NodeKind::Join;
        hash.op = "Hash Join".into();
        hash.children.clear();
        hash.warnings = vec![PlanWarning::Spill];
        crate::analysis::plan_fixture::edit(plan, |plan| {
            plan.root.id = 8;
            plan.root.kind = NodeKind::Sort;
            plan.root.op = "Sort".into();
            plan.root.warnings = vec![PlanWarning::Spill];
            plan.root.children = vec![hash];
        });
        snapshot
    }

    fn sort_and_spill(snapshot: &Snapshot, sort_node: Option<u32>, spill_node: Option<u32>) -> Vec<Finding> {
        let id = &snapshot.queries()[0].id;
        let mut sort = finding("plan-insights", "native-sort", id);
        sort.facts.cause = Some(FindingCause::Sort);
        sort.queries[0].plan_node = sort_node;
        let mut spill = finding("plan-insights", "native-spill", id);
        spill.facts.cause = Some(FindingCause::Spill);
        spill.queries[0].plan_node = spill_node;
        vec![sort, spill]
    }
    fn index_pair(s: &Snapshot) -> Vec<Finding> {
        let mut candidate = finding("filtered-scan", "shop.orders(state)", &s.queries()[0].id);
        candidate.subject = support::subject(SubjectKind::Table, "shop.orders");
        candidate.facts.catalog_refs = vec![CatalogObjectRef::Table { schema: "shop".into(), table: "orders".into() }];
        candidate.facts.index_keys = vec!["state".into()];
        candidate.fix = Some(Fix {
            summary: "Candidate index".into(),
            sql: Some(culprit_model::SuggestedSql::user_statement(
                "CREATE INDEX ix_orders_state ON shop.orders (state)",
            )),
            cost: None,
        });
        let mut fk = finding("unindexed-fk", "shop.orders(state)", &s.queries()[0].id);
        fk.subject = candidate.subject.clone();
        fk.facts.catalog_refs = vec![
            candidate.facts.catalog_refs[0].clone(),
            CatalogObjectRef::ForeignKey { schema: "shop".into(), table: "orders".into(), name: "order_state".into() },
            CatalogObjectRef::Table { schema: "shop".into(), table: "states".into() },
        ];
        fk.facts.index_keys = candidate.facts.index_keys.clone();
        vec![candidate, fk]
    }

    #[test]
    fn a_covered_finding_names_the_cause_that_remains() {
        let s = snapshot();
        let id = &s.queries()[0].id;
        let mut findings = vec![finding("heavy-query", id, id), finding("regression", id, id)];
        let trace = Rule(Policy::Heavy).refine_fixture_traced(&s, &mut findings);
        assert_eq!(findings.len(), 1);
        assert!(matches!(&trace[0].outcome,RefinementOutcome::Covered {by} if by==&vec![findings[0].id.to_string()]));
        assert_eq!(trace[0].finding, Some(format!("heavy-query:{id}")));
    }

    #[test]
    fn unknown_time_or_missing_allocating_queries_do_not_explain_time_away() {
        let s = snapshot();
        let id = &s.queries()[0].id;
        let mut heavy = finding("heavy-query", id, id);
        let cause = finding("regression", id, id);
        heavy.impact.db_time_share = None;
        assert!(decide(Policy::Heavy, &s, &[heavy.clone(), cause.clone()]).is_empty());
        heavy.impact.db_time_share = Some(1.0);
        let mut mixed = cause;
        mixed.queries.push(QueryRef { id: "not-in-the-scan".into(), plan_node: None, note: None });
        assert!(decide(Policy::Heavy, &s, &[heavy, mixed]).is_empty());
    }

    #[test]
    fn a_sort_with_no_statement_evidence_is_not_vacuously_covered() {
        let s = snapshot();
        let id = &s.queries()[0].id;
        let mut sort = finding("plan-insights", "big-sort:shop.orders", id);
        sort.facts.cause = Some(FindingCause::Sort);
        sort.queries.clear();
        assert!(decide(Policy::SpillSort, &s, &[sort, finding("temp-spill", id, id)]).is_empty());
    }

    #[test]
    fn recorded_temporary_work_does_not_cover_an_independent_sort_or_explain_query_time_away() {
        let s = spilling_sort_snapshot();
        let id = &s.queries()[0].id;
        let mut sort = finding("plan-insights", "sort", id);
        sort.facts.cause = Some(FindingCause::Sort);
        sort.queries[0].plan_node = Some(8);
        let heavy = finding("heavy-query", id, id);
        let mut observed = finding("temp-spill", id, id);
        observed.actionability = culprit_model::finding::Actionability::Information;
        observed.impact.db_time_share = None;
        observed.impact.time_ms_per_day = None;
        assert!(decide(Policy::SpillSort, &s, &[sort.clone(), observed.clone()]).is_empty());
        assert!(decide(Policy::Heavy, &s, &[heavy, observed]).is_empty());

        let mut confirmed = finding("plan-warnings", "native-spill", id);
        confirmed.facts.cause = Some(FindingCause::Spill);
        confirmed.queries[0].plan_node = Some(8);
        assert_eq!(decide(Policy::SpillSort, &s, &[sort, confirmed]).len(), 1);
    }

    #[test]
    fn observed_runtime_variation_does_not_explain_a_heavy_querys_measured_time_away() {
        use culprit_model::finding::{Actionability, FindingRuntimeVariation};
        let s = snapshot();
        let id = &s.queries()[0].id;
        for shape in [
            FindingRuntimeVariation::PlanAverages { faster_plan: "fast".into(), slower_plan: "slow".into() },
            FindingRuntimeVariation::RuntimeTail,
        ] {
            let mut heavy = finding("heavy-query", id, id);
            heavy.impact.time_ms_per_day = Some(1_000_000.0);
            let mut observation = finding("embedded-runtime-observation", id, id);
            observation.facts.runtime_variation = Some(shape.clone());
            observation.actionability = Actionability::Information;
            observation.severity = Severity::Low;
            let mut findings = vec![heavy.clone(), observation];
            let trace = Rule(Policy::Heavy).refine_fixture_traced(&s, &mut findings);
            assert!(trace.is_empty(), "a typed observed shape does not establish a cause");
            assert_eq!(findings.len(), 2);
            assert_eq!(findings[0].severity, heavy.severity);
            assert_eq!(findings[0].impact.db_time_share, heavy.impact.db_time_share);
            assert_eq!(findings[0].impact.time_ms_per_day, heavy.impact.time_ms_per_day);
            assert_eq!(findings[0].queries.len(), 1);
            assert_eq!(findings[0].queries[0].id, *id);
            assert_eq!(findings[1].facts.runtime_variation, Some(shape));
        }
    }

    #[test]
    fn only_the_same_native_spilling_sort_in_the_selected_actual_plan_covers_its_sort_finding() {
        let s = spilling_sort_snapshot();
        let mut findings = sort_and_spill(&s, Some(8), Some(8));
        let trace = Rule(Policy::SpillSort).refine_fixture_traced(&s, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].facts.cause, Some(FindingCause::Spill));
        assert_eq!(trace.len(), 1);
        assert!(
            matches!(&trace[0].outcome, RefinementOutcome::Covered { by } if by == &vec![findings[0].id.to_string()])
        );
    }

    #[test]
    fn a_native_spill_warning_keeps_its_typed_operator_but_does_not_cover_independently_measured_query_time() {
        let s = spilling_sort_snapshot();
        let id = &s.queries()[0].id;
        let native = crate::analysis::checks::test_kit_run(&crate::analysis::queries::PlanWarningsCheck, &s);
        let spill = native
            .into_iter()
            .find(|finding| finding.facts.cause == Some(FindingCause::Spill))
            .expect("native spill warning");
        assert_eq!(spill.queries[0].id, *id);
        assert_eq!(spill.queries[0].plan_node, Some(8));
        assert_eq!(spill.impact.db_time_share, Some(1.0), "query context is distinct from a timed spill contribution");
        let heavy = finding("heavy-query", id, id);
        assert!(decide(Policy::Heavy, &s, &[heavy, spill]).is_empty());
    }

    #[test]
    fn a_hash_spill_or_an_unknown_operator_cannot_cover_an_independent_sort_in_the_same_statement() {
        let mut s = spilling_sort_snapshot();
        crate::analysis::plan_fixture::edit(s.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap(), |plan| {
            plan.root.warnings.clear()
        });
        assert!(decide(Policy::SpillSort, &s, &sort_and_spill(&s, Some(8), Some(3))).is_empty());
        let s = spilling_sort_snapshot();
        for (sort, spill) in [(None, Some(8)), (Some(8), None), (None, None), (Some(99), Some(99)), (Some(8), Some(3))]
        {
            assert!(decide(Policy::SpillSort, &s, &sort_and_spill(&s, sort, spill)).is_empty());
        }
        let mut grouped = sort_and_spill(&s, Some(8), Some(8));
        grouped[0].queries.push(QueryRef { id: "unqualified-statement".into(), plan_node: Some(8), note: None });
        assert!(decide(Policy::SpillSort, &s, &grouped).is_empty());
    }

    #[test]
    fn absent_estimated_or_ambiguous_selected_plan_nodes_do_not_establish_operator_coverage() {
        for shape in ["estimated", "generic", "missing-plan", "wrong-kind", "no-verdict", "duplicate-node"] {
            let mut s = spilling_sort_snapshot();
            let query = &mut s.workload.as_mut().unwrap().queries[0];
            if shape == "missing-plan" {
                query.plan = None;
            } else {
                let plan = query.plan.as_mut().unwrap();
                match shape {
                    "estimated" => crate::analysis::plan_fixture::edit(plan, |plan| plan.kind = PlanKind::Estimated),
                    "generic" => crate::analysis::plan_fixture::edit(plan, |plan| plan.kind = PlanKind::Generic),
                    "wrong-kind" => crate::analysis::plan_fixture::edit(plan, |plan| plan.root.kind = NodeKind::Join),
                    "no-verdict" => crate::analysis::plan_fixture::edit(plan, |plan| plan.root.warnings.clear()),
                    "duplicate-node" => {
                        let mut invalid = plan.portable().clone();
                        invalid.root.children[0].id = 8;
                        assert!(culprit_portable_roster::BuiltinPlan::new(invalid).is_err());
                        continue;
                    }
                    _ => unreachable!(),
                }
            }
            assert!(decide(Policy::SpillSort, &s, &sort_and_spill(&s, Some(8), Some(8))).is_empty(), "{shape}");
        }
    }

    #[test]
    fn a_candidate_withheld_for_missing_work_cannot_hide_the_foreign_key() {
        let mut s = snapshot();
        let w = s.workload.as_mut().unwrap();
        let q = &mut w.queries[0];
        q.mean_time_ms = 0.001;
        q.total_time_ms = 0.1;
        w.total_time_ms = 0.1;
        assert!(!lifecycle::has_measured_index_work(&s, &index_pair(&s)[0]));
        for reverse in [false, true] {
            let mut findings = index_pair(&s);
            if reverse {
                lifecycle::Rule(lifecycle::Policy::IndexWork).refine_fixture(&s, &mut findings);
            }
            Rule(Policy::ForeignKey).refine_fixture(&s, &mut findings);
            if !reverse {
                lifecycle::Rule(lifecycle::Policy::IndexWork).refine_fixture(&s, &mut findings);
            }
            assert!(findings.iter().any(|f| f.check == "unindexed-fk"));
        }
        let material = snapshot();
        let mut findings = index_pair(&material);
        let trace = Rule(Policy::ForeignKey).refine_fixture_traced(&material, &mut findings);
        assert_eq!(findings.len(), 1);
        assert!(matches!(&trace[0].outcome,RefinementOutcome::Covered {by} if by==&vec![findings[0].id.to_string()]));
    }

    #[test]
    fn a_parent_lookup_cannot_cover_a_different_foreign_key_child_with_the_same_display_name() {
        let s = snapshot();
        let mut pair = index_pair(&s);
        for finding in &mut pair {
            finding.subject.name = "shop.eu.orders".into();
        }
        let parent = CatalogObjectRef::Table { schema: "shop.eu".into(), table: "orders".into() };
        let child = CatalogObjectRef::Table { schema: "shop".into(), table: "eu.orders".into() };
        pair[1].facts.catalog_refs = vec![
            child.clone(),
            CatalogObjectRef::ForeignKey {
                schema: "shop".into(),
                table: "eu.orders".into(),
                name: "order_state".into(),
            },
            parent.clone(),
        ];
        for _ in 0..2 {
            pair[0].facts.catalog_refs = vec![parent.clone()];
            pair[0].fix.as_mut().unwrap().sql = Some(culprit_model::SuggestedSql::user_statement(
                "CREATE INDEX ix_state ON [shop.eu].[orders] (state)",
            ));
            assert!(decide(Policy::ForeignKey, &s, &pair).is_empty());
            pair[0].facts.catalog_refs = vec![child.clone()];
            pair[0].fix.as_mut().unwrap().sql = Some(culprit_model::SuggestedSql::user_statement(
                "CREATE INDEX ix_state ON [shop].[eu.orders] (state)",
            ));
            assert_eq!(decide(Policy::ForeignKey, &s, &pair).len(), 1);
            pair[1].facts.catalog_refs.reverse();
        }
    }

    #[test]
    fn filtered_or_sql_less_candidates_leave_foreign_key_advice_visible() {
        let s = snapshot();
        for sql in [
            None,
            Some(culprit_model::SuggestedSql::user_statement(
                "CREATE INDEX ix_orders_state ON shop.orders (state) WHERE state = 1",
            )),
        ] {
            let mut findings = index_pair(&s);
            findings[0].fix.as_mut().unwrap().sql = sql;
            Rule(Policy::ForeignKey).refine_fixture(&s, &mut findings);
            assert_eq!(findings.len(), 2);
        }
    }

    #[test]
    fn a_rewrite_must_target_the_same_observed_table_as_the_scan() {
        let s = snapshot();
        let mut scan = index_pair(&s).remove(0);
        scan.subject.name = "shop.eu.orders".into();
        let observed = CatalogObjectRef::Table { schema: "shop.eu".into(), table: "orders".into() };
        scan.facts.catalog_refs = vec![observed.clone()];
        let mut rewrite = finding("plan-insights", "non-sargable", &s.queries()[0].id);
        rewrite.facts.cause = Some(FindingCause::PredicateRewrite);
        rewrite.subject = scan.subject.clone();
        let unrelated = CatalogObjectRef::Table { schema: "shop".into(), table: "eu.orders".into() };
        for refs in [Vec::new(), vec![unrelated]] {
            rewrite.facts.catalog_refs = refs;
            assert!(decide(Policy::Rewrite, &s, &[scan.clone(), rewrite.clone()]).is_empty());
        }
        rewrite.facts.catalog_refs = vec![observed];
        assert_eq!(decide(Policy::Rewrite, &s, &[scan, rewrite]).len(), 1);
    }

    #[test]
    fn translating_human_text_does_not_change_coverage() {
        let s = spilling_sort_snapshot();
        let id = &s.queries()[0].id;
        let mut rewrite = finding("plan-insights", "non-sargable:shop.orders", id);
        rewrite.facts.cause = Some(FindingCause::PredicateRewrite);
        rewrite.subject = support::subject(SubjectKind::Table, "shop.orders");
        rewrite.facts.catalog_refs = vec![CatalogObjectRef::Table { schema: "shop".into(), table: "orders".into() }];
        let mut sort = finding("plan-insights", "big-sort:shop.orders", id);
        sort.facts.cause = Some(FindingCause::Sort);
        sort.queries[0].plan_node = Some(8);
        let mut native_spill = finding("plan-warnings", "native-spill", id);
        native_spill.facts.cause = Some(FindingCause::Spill);
        native_spill.queries[0].plan_node = Some(8);
        native_spill.severity = Severity::High;
        let mut plan_regression = finding("plan-regression", id, id);
        plan_regression.facts.refine_role = Some(FindingRole::PlanRegression);
        plan_regression.facts.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
        let pairs = [
            (Policy::Rewrite, vec![index_pair(&s).remove(0), rewrite]),
            (Policy::Heavy, vec![finding("heavy-query", id, id), finding("regression", id, id)]),
            (Policy::ForeignKey, index_pair(&s)),
            (Policy::Regression, vec![plan_regression, finding("regression", id, id)]),
            (Policy::SpillSort, vec![sort, native_spill]),
        ];
        for (policy, mut findings) in pairs {
            let expected = decide(policy, &s, &findings);
            assert!(!expected.is_empty());
            for f in &mut findings {
                f.id =
                    culprit_model::FindingId::parse("opaque:spill:force:unrelated").expect("valid fixture identifier");
                f.title = "Other title".into();
                f.summary = "Different wording".into();
                f.caveats = vec!["Other caveat".into()];
                f.verify = vec!["Other words".into()];
                for metric in &mut f.metrics {
                    metric.label = "Translated evidence label".into();
                    if metric.text.is_some() {
                        metric.text = Some("Translated evidence text".into());
                    }
                }
                if let Some(fix) = &mut f.fix {
                    fix.summary = "Other fix wording".into();
                }
            }
            assert_eq!(expected, decide(policy, &s, &findings));
        }
    }
}
