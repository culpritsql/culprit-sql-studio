//! What the rules read from a step before any of them judges it.

use super::*;
use culprit_model::{PortablePlanRule, plan::RelationalInputKind};

pub(super) fn plan(kind: PlanKind, root: PlanNode) -> PortablePlan {
    PortablePlan {
        engine: crate::ID,
        statement: None,
        kind,
        total_cost: 1.0,
        root,
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props: Default::default(),
        facts: Default::default(),
        raw: None,
        insights: None,
        view: None,
    }
}

pub(super) fn step(id: u32, op: &str, kind: NodeKind, estimated: f64, actual: f64, runs: f64) -> PlanNode {
    PlanNode {
        names: Default::default(),
        facts: Default::default(),
        id,
        op: op.into(),
        kind,
        detail: None,
        object: None,
        index: None,
        seek_predicate: None,
        predicate: None,
        est_rows: estimated,
        est_executions: runs.max(1.0),
        act_rows: Some(actual),
        act_executions: Some(runs),
        rows_read: None,
        table_rows: None,
        subtree_cost: 1.0,
        self_cost: 1.0,
        act_time_ms: None,
        warnings: Vec::new(),
        props: Default::default(),
        children: Vec::new(),
        runtime: None,
    }
}

#[test]
fn a_stored_table_with_a_dot_in_its_name_is_not_taken_for_a_variable() {
    let read = |object: &str| {
        let mut scan = step(0, "Table Scan", NodeKind::Scan, 1.0, 1.0, 1.0);
        scan.object = Some(object.into());
        relational_input_kind(&scan)
    };
    for variable in ["@Rows", "tempdb.dbo.#work"] {
        assert_eq!(read(variable), Some(RelationalInputKind::Unknown), "{variable}");
    }
    for table in ["dbo.Items", "dbo.[archive.@Rows]"] {
        assert_eq!(read(table), None, "{table}");
    }
}

#[test]
fn values_other_than_the_compiled_ones_count_only_in_a_plan_that_has_run() {
    use culprit_model::plan::{PlanParameter, PlanParameterComparison, PlanParameterContext};
    use culprit_model::plan_facts::PlanParameterValueState::Recorded;
    let other = PlanParameter {
        name: Some("@customer".into()),
        data_type: Some("int".into()),
        compiled: Recorded,
        runtime: Recorded,
        comparison: PlanParameterComparison::DifferentRepresentation,
        integer_values_equal: Some(false),
    };
    let context = PlanParameterContext {
        retrieved_from_cache: Some(true),
        parameters: vec![other],
        uses: Vec::new(),
        issues: Vec::new(),
    };
    let findings = |kind, runs| {
        let mut seek = step(1, "Index Seek", NodeKind::Seek, 1.0, 1.0, 1.0);
        seek.act_executions = runs;
        let mut plan = plan(kind, seek);
        plan.facts.parameter_context = Some(context.clone());
        parameters::context(&Cx::new(&plan, &crate::PLAN_POLICY)).len()
    };
    assert_eq!(findings(PlanKind::Actual, Some(1.0)), 1);
    assert_eq!(findings(PlanKind::Actual, None), 0);
    assert_eq!(findings(PlanKind::Estimated, Some(1.0)), 0);
}

#[test]
fn a_loop_over_a_variable_or_a_row_count_spool_is_judged_here() {
    let judges = crate::PLAN_POLICY.query_work().judges_loop.unwrap();
    let loop_over = |outer: &str, inner_op: &str| {
        let mut children = vec![
            step(2, "Table Scan", NodeKind::Scan, 1.0, 1.0, 1.0),
            step(3, inner_op, NodeKind::Seek, 1.0, 1.0, 1.0),
        ];
        children[0].object = Some(outer.into());
        PlanNode { children, ..step(1, "Nested Loops", NodeKind::Join, 1.0, 1.0, 1.0) }
    };
    assert!(judges(&loop_over("@Rows", "Index Seek")));
    assert!(judges(&loop_over("dbo.Items", "Row Count Spool")));
    assert!(!judges(&loop_over("dbo.Items", "Index Seek")));
}

/// A finding of the shared rules about one step, with their advice for a stored table.
fn shared_finding(cx: &Cx<'_>, rule: PortablePlanRule, node: u32) -> PlanInsight {
    let mut draft = Draft::new(rule.id(), InsightArea::Statistics, 1.0, vec![node]);
    draft.detail = "Its statistics are old.".into();
    draft.fix = "Read the table's statistics again.".into();
    draft.fix_sql = Some(culprit_model::AdviceSql::from_fragment(crate::advice_fragments::INSPECT_AUTO_STATS));
    draft.verify = "Run it again.".into();
    draft.finish(cx.plan, cx.policy)
}

#[test]
fn a_variable_gets_no_advice_for_a_stored_table() {
    use culprit_model::plan::{RelationalInput, RelationalInputProvenance};
    let told = |rule, kind: Option<(RelationalInputKind, RelationalInputProvenance)>| {
        let mut scan = step(1, "Table Scan", NodeKind::Scan, 1.0, 10_000.0, 1.0);
        scan.object = Some("dbo.Items".into());
        scan.facts.relational_input = kind.map(|(kind, provenance)| RelationalInput { kind, provenance });
        let plan = plan(PlanKind::Actual, scan);
        let cx = Cx::new(&plan, &crate::PLAN_POLICY);
        let mut told = vec![shared_finding(&cx, rule, 1)];
        table_inputs::correct_advice(&cx, &mut told);
        told.remove(0)
    };
    let variable = Some((RelationalInputKind::LocalTableVariable, RelationalInputProvenance::NativeDeclaration));
    let advice = t!("insight.misestimate.fix.local_table_variable", table = "Items");
    for rule in [PortablePlanRule::Misestimate, PortablePlanRule::ScanFilter] {
        let corrected = told(rule, variable);
        assert_eq!((corrected.fix.as_str(), corrected.fix_sql), (advice.as_str(), None));
        assert_eq!(corrected.verify.as_str(), t!("insight.relational_input.verify"));
        let kept = told(rule, None);
        assert_eq!(kept.fix.as_str(), "Read the table's statistics again.");
        assert!(kept.fix_sql.is_some());
    }
    assert_ne!(told(PortablePlanRule::Misestimate, variable).detail.as_str(), "Its statistics are old.");
    assert_eq!(told(PortablePlanRule::ScanFilter, variable).detail.as_str(), "Its statistics are old.");
    // Another shared rule about the same step keeps its own words.
    assert!(told(PortablePlanRule::Spill, variable).fix_sql.is_some());
}

#[test]
fn an_exchange_that_wrote_to_tempdb_is_no_problem_of_the_memory_grant() {
    let told = |spilled, pages: Option<f64>| {
        let mut exchange = step(1, "Parallelism", NodeKind::Parallelism, 1.0, 1.0, 1.0);
        exchange.facts.exchange_spill = spilled;
        exchange.runtime = Some(culprit_model::actual::NodeRuntime { spill_pages: pages, ..Default::default() });
        let plan = plan(PlanKind::Actual, exchange);
        memory::exchange_spill(&Cx::new(&plan, &crate::PLAN_POLICY))
    };
    assert!(told(None, Some(640.0)).is_empty());
    let [sized] = told(Some(true), Some(640.0)).try_into().ok().unwrap();
    assert_eq!(sized.title.render(), t!("insight.spill.exchange.title_size", op = "Parallelism", size = "5.0 MB"));
    assert_eq!(sized.detail.render(), t!("insight.spill.exchange.detail"));
    let [unsized_] = told(Some(true), None).try_into().ok().unwrap();
    assert_eq!(unsized_.title.render(), t!("insight.spill.exchange.title", op = "Parallelism"));
}

fn computed(id: u32, table: &str, rows: f64) -> PlanNode {
    let mut node = step(id, "Compute Scalar", NodeKind::Compute, rows, rows, 1.0);
    node.object = Some(table.into());
    node.facts.user_functions = vec!["dbo.Calculate".into()];
    node
}

#[test]
fn the_same_rule_can_report_separate_steps_but_skips_system_objects() {
    use culprit_model::plan::view::PlanViewContext;
    let mut parent = step(0, "Concatenation", NodeKind::Other, 3.0, 3.0, 1.0);
    parent.children = vec![computed(1, "dbo.A", 1.0), computed(2, "sys.tables", 1.0), computed(3, "dbo.B", 1.0)];
    let plan = plan(PlanKind::Actual, parent);
    let context = PlanViewContext { measurement: None, runs: None, insights: None };
    let input = ContributionInput { plan: &plan, policy: &crate::PLAN_POLICY, context: &context };
    let mut insights = Vec::new();
    contribute(input, None, &mut insights).unwrap();
    let functions = insights.into_iter().filter(|item| item.rule == MssqlPlanRule::ScalarUdf.id());
    assert_eq!(functions.map(|item| item.nodes).collect::<Vec<_>>(), [vec![1], vec![3]]);
}

#[test]
fn a_large_number_of_function_calls_is_only_a_fallback_when_time_was_not_measured() {
    let floor = |rows, time| {
        let mut plan = plan(PlanKind::Actual, computed(1, "dbo.A", rows));
        plan.facts.elapsed_ms = Some(100.0);
        plan.facts.udf_elapsed_ms = time;
        query::scalar_udf(&Cx::new(&plan, &crate::PLAN_POLICY)).remove(0).floor
    };
    assert_eq!(floor(9_999.0, None), Severity::Low);
    assert_eq!(floor(10_000.0, None), Severity::Medium);
    assert_eq!(floor(10_000.0, Some(1.0)), Severity::Low);
}

#[test]
fn parameter_context_names_only_the_first_four_examples() {
    use culprit_model::plan_facts::{
        PlanParameter, PlanParameterComparison, PlanParameterContext, PlanParameterValueState,
    };
    let parameters = (1..=5)
        .map(|id| PlanParameter {
            name: Some(format!("@input{id}")),
            data_type: Some("int".into()),
            compiled: PlanParameterValueState::Recorded,
            runtime: PlanParameterValueState::Recorded,
            comparison: PlanParameterComparison::DifferentRepresentation,
            integer_values_equal: Some(false),
        })
        .collect();
    let mut plan = plan(PlanKind::Actual, step(1, "Index Seek", NodeKind::Seek, 1.0, 1.0, 1.0));
    plan.facts.parameter_context = Some(PlanParameterContext {
        retrieved_from_cache: Some(true),
        parameters,
        uses: Vec::new(),
        issues: Vec::new(),
    });
    let detail = parameters::context(&Cx::new(&plan, &crate::PLAN_POLICY)).remove(0).detail.render();
    for name in ["@input1", "@input2", "@input3", "@input4"] {
        assert!(detail.contains(name), "{detail}");
    }
    assert!(!detail.contains("@input5"), "{detail}");
}
