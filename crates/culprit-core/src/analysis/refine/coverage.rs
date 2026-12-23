//! Core fixture tests for portable coverage refinement rules in `culprit_checks::refine::coverage`.

use super::{Finding, FindingCause, Severity, SubjectKind, support, with_profile};
use crate::SnapshotDraft as Snapshot;
use culprit_checks::refine::coverage::{Decision, Policy};
use culprit_model::plan::{NodeKind, PlanKind, PlanWarning};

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

#[cfg(test)]
mod tests {
    use super::{
        Finding, FindingCause, NodeKind, PlanKind, PlanWarning, Policy, Severity, SubjectKind, decide, support,
    };
    use crate::SnapshotDraft as Snapshot;
    use culprit_model::finding::{Category, QueryRef};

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
}
