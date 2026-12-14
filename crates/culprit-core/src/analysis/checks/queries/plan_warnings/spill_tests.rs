use super::{Finding, PlanWarningsCheck};
use crate::SnapshotDraft as Snapshot;
use culprit_model::plan::PlanWarning;
use culprit_model::plan::facts::{
    PlanMemoryGrantFeedback, PlanMemoryGrantFeedbackState, RelationalInput, RelationalInputKind,
    RelationalInputProvenance,
};
use culprit_model::t;
use culprit_model::{
    actual::NodeRuntime,
    plan::{NodeKind, PlanKind},
};

fn snapshot(kind: NodeKind, op: &str) -> Snapshot {
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    let mut plan = snapshot.queries().iter().find_map(|query| query.plan.clone()).unwrap();
    crate::analysis::plan_fixture::edit(&mut plan, |plan| {
        plan.kind = PlanKind::Actual;
        plan.warnings.clear();
        plan.facts = Default::default();
        plan.facts.memory_requested_kb = Some(8192.0);
        plan.facts.memory_granted_kb = Some(512.0);
        plan.root.id = 41;
        plan.root.kind = kind;
        plan.root.op = op.into();
        plan.root.object = None;
        plan.root.children.clear();
        plan.root.warnings = vec![PlanWarning::Spill];
        plan.root.facts = Default::default();
        plan.root.est_rows = 10_000.0;
        plan.root.act_rows = Some(10_000.0);
        plan.root.est_executions = 1.0;
        plan.root.act_executions = Some(1.0);
        plan.root.runtime = Some(NodeRuntime { spill_pages: Some(640.0), ..Default::default() });
    });
    let mut query = crate::analysis::support::tests::sample();
    query.text = "SELECT id FROM dbo.orders".into();
    query.executions = 1000.0;
    query.total_time_ms = 100_000.0;
    query.mean_time_ms = 100.0;
    query.plan = Some(plan);
    let workload = snapshot.workload.as_mut().unwrap();
    workload.total_time_ms = query.total_time_ms;
    workload.queries = vec![query];
    snapshot
}

fn spill(snapshot: &Snapshot) -> Finding {
    crate::analysis::checks::test_kit_run(&PlanWarningsCheck, snapshot)
        .into_iter()
        .find(|finding| finding.facts.cause == Some(culprit_model::finding::FindingCause::Spill))
        .unwrap()
}

#[test]
fn the_finding_reuses_qualified_native_spill_guidance_size_and_verification() {
    let snapshot = snapshot(NodeKind::Sort, "Sort");
    let plan = snapshot.queries()[0].plan.as_ref().unwrap();
    let native = {
        let plan: &culprit_portable_roster::BuiltinPlan = plan;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&plan.engine)).unwrap();
        let view = crate::engines::PlanView::resolve(plan, &roster).unwrap();
        crate::analysis::plan_presentation::insights_in(crate::analysis::plan_presentation::PlanInput::from_view(view))
            .unwrap()
            .items
    }
    .into_iter()
    .find(|insight| insight.rule == culprit_model::PortablePlanRule::Spill.id())
    .unwrap();
    let finding = spill(&snapshot);
    assert!(finding.title.contains("5.0 MB"));
    assert_eq!(finding.summary, native.detail.as_str());
    assert_eq!(finding.fix.as_ref().unwrap().summary, native.fix.as_str());
    assert_eq!(finding.verify, [native.verify.as_str()]);
    assert!(finding.fix.as_ref().unwrap().sql.is_none());
    assert_eq!(finding.queries[0].plan_node, Some(41));
    assert_eq!(plan.facts.memory_granted_kb, Some(512.0));
}

#[test]
fn hash_spills_above_native_tvp_and_local_inputs_cannot_get_statistics_or_sort_cures() {
    for input in [
        RelationalInput {
            kind: RelationalInputKind::TableValuedParameter,
            provenance: RelationalInputProvenance::NativeParameterMetadata,
        },
        RelationalInput {
            kind: RelationalInputKind::LocalTableVariable,
            provenance: RelationalInputProvenance::NativeDeclaration,
        },
    ] {
        let mut snapshot = snapshot(NodeKind::Join, "Hash Match");
        let plan = snapshot.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
        let mut rows = plan.root.clone();
        rows.id = 42;
        rows.op = "Table Scan".into();
        rows.kind = NodeKind::Scan;
        rows.object = Some("@input".into());
        rows.warnings.clear();
        rows.runtime = None;
        rows.est_rows = 100.0;
        rows.facts.relational_input = Some(input);
        crate::analysis::plan_fixture::edit(plan, |plan| plan.root.children.push(rows));
        let finding = spill(&snapshot);
        assert!(finding.summary.contains("mismatch alone does not establish"));
        let fix = finding.fix.as_ref().unwrap();
        assert!(fix.sql.is_none());
        assert!(!fix.summary.contains("statistics") && !fix.summary.contains("required order"));
        assert!(!fix.summary.contains("150") && !fix.summary.contains("2019"));
    }
}

#[test]
fn a_plan_only_warning_preserves_the_symptom_without_inventing_operator_cause_or_a_mutation() {
    for engine in [
        culprit_portable_roster::engine_ids::MSSQL,
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::YUGABYTE,
        culprit_portable_roster::engine_ids::MYSQL,
    ] {
        let source = snapshot(NodeKind::Other, "Unresolved operator");
        let mut query = source.queries()[0].clone();
        let original = query.plan.as_ref().unwrap();
        let mut plan = crate::analysis::plan_fixture::for_owner(original, engine.clone());
        crate::analysis::plan_fixture::edit(&mut plan, |plan| {
            plan.root.warnings.clear();
            plan.root.runtime = None;
            plan.warnings = vec![PlanWarning::Spill];
        });
        query.plan = Some(plan);
        let mut snapshot = crate::analysis::waits::snapshot_with(engine);
        let workload = snapshot.workload.as_mut().unwrap();
        workload.total_time_ms = query.total_time_ms;
        workload.queries = vec![query];
        let finding = spill(&snapshot);
        assert!(finding.summary.contains("does not establish its size, elapsed cost or cause"));
        assert_eq!(finding.queries[0].plan_node, None);
        assert!(finding.fix.as_ref().unwrap().sql.is_none());
        assert!(finding.fix.as_ref().unwrap().summary.contains("Establish the mechanism before changing"));
        assert!(finding.verify[0].contains("owned test environment"));
        assert!(!finding.verify[0].contains("should be gone"));
    }
}

#[test]
fn a_plan_level_duplicate_keeps_one_spill_at_the_measured_operator() {
    let mut snapshot = snapshot(NodeKind::Sort, "Sort");
    let plan = snapshot.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
    crate::analysis::plan_fixture::edit(plan, |plan| plan.warnings.push(PlanWarning::Spill));
    let findings = crate::analysis::checks::test_kit_run(&PlanWarningsCheck, &snapshot);
    let mut spills =
        findings.iter().filter(|finding| finding.facts.cause == Some(culprit_model::finding::FindingCause::Spill));
    let observed = spills.next().unwrap();
    assert!(spills.next().is_none());
    assert_eq!(observed.queries.len(), 1);
    assert_eq!(observed.queries[0].plan_node, Some(41));
}

#[test]
fn the_selected_native_operator_cannot_borrow_another_spills_sort_advice() {
    let mut snapshot = snapshot(NodeKind::Join, "Hash Match");
    let plan = snapshot.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
    let mut sort = plan.root.clone();
    sort.id = 42;
    sort.kind = NodeKind::Sort;
    sort.op = "Sort".into();
    crate::analysis::plan_fixture::edit(plan, |plan| plan.root.children.push(sort));
    let finding = spill(&snapshot);
    assert_eq!(finding.queries[0].plan_node, Some(41));
    assert!(finding.title.contains("Hash Match"));
    assert!(!finding.fix.as_ref().unwrap().summary.contains("required order"));
}

#[test]
fn a_native_disabled_feedback_verdict_adds_context_without_replacing_the_spill_or_its_advice() {
    let mut snapshot = snapshot(NodeKind::Sort, "Sort");
    let baseline = spill(&snapshot);
    let plan = snapshot.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
    crate::analysis::plan_fixture::edit(plan, |plan| {
        plan.facts.memory_grant_feedback = Some(PlanMemoryGrantFeedback {
            state: PlanMemoryGrantFeedbackState::DisabledUnstable,
            previous_grant_kb: Some("9007199254740993".into()),
            runtime_observed: true,
            issues: vec![],
        })
    });
    let finding = spill(&snapshot);
    assert!(finding.metrics.iter().any(|metric| metric.is("check.plan_warnings.metric.memory_feedback")));
    assert_eq!(finding.severity, baseline.severity);
    assert_eq!(finding.confidence, baseline.confidence);
    assert_eq!(finding.fix.as_ref().unwrap().summary, baseline.fix.as_ref().unwrap().summary);
    assert!(finding.fix.as_ref().unwrap().sql.is_none());
    assert_eq!(finding.facts.cause, Some(culprit_model::finding::FindingCause::Spill));
    assert_eq!(finding.verify[0], baseline.verify[0]);
    assert_eq!(finding.verify.len(), 2);
    assert_eq!(
        finding.summary,
        t!(
            "check.plan_warnings.summary.spill_with_feedback",
            spill = baseline.summary.clone(),
            feedback = t!("insight.memory_grant_feedback.detail")
        )
    );
    let facts = &snapshot.queries()[0].plan.as_ref().unwrap().facts;
    assert_eq!(facts.memory_requested_kb, Some(8192.0));
    assert_eq!(facts.memory_granted_kb, Some(512.0));
}

#[test]
fn healthy_unknown_estimated_and_runtime_free_feedback_cannot_become_a_spill_mechanism() {
    for (state, runtime_observed, kind) in [
        (PlanMemoryGrantFeedbackState::Stable, true, PlanKind::Actual),
        (PlanMemoryGrantFeedbackState::AccurateGrant, true, PlanKind::Actual),
        (PlanMemoryGrantFeedbackState::Unrecognized, true, PlanKind::Actual),
        (PlanMemoryGrantFeedbackState::DisabledUnstable, false, PlanKind::Actual),
        (PlanMemoryGrantFeedbackState::DisabledUnstable, true, PlanKind::Estimated),
    ] {
        let mut snapshot = snapshot(NodeKind::Sort, "Sort");
        crate::analysis::plan_fixture::edit(
            snapshot.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap(),
            |plan| plan.kind = kind,
        );
        let baseline = spill(&snapshot);
        let plan = snapshot.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap();
        crate::analysis::plan_fixture::edit(plan, |plan| {
            plan.props.insert("IsMemoryGrantFeedbackAdjusted".into(), "No: Feedback disabled".into())
        });
        crate::analysis::plan_fixture::edit(plan, |plan| {
            plan.facts.memory_grant_feedback = Some(PlanMemoryGrantFeedback {
                state,
                previous_grant_kb: Some("8192".into()),
                runtime_observed,
                issues: vec![],
            })
        });
        let finding = spill(&snapshot);
        assert!(!finding.metrics.iter().any(|metric| metric.is("check.plan_warnings.metric.memory_feedback")));
        assert_eq!(finding.summary, baseline.summary);
        assert_eq!(finding.verify, baseline.verify);
    }
}
