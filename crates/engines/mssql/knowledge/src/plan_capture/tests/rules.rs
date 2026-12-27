//! What SQL Server's plan rules say together with the shared ones, on plans built by hand.

use culprit_model::{
    Properties, format,
    plan::{
        AdmittedPlan, NodeKind, PlanInsight, PlanInsights, PlanKind, PlanNode, PortablePlan, fixture::edit,
        view::PlanViewContext,
    },
};
use culprit_mssql_portable::plan::{MssqlPlanRule, RetainedParameterMechanism, retained_parameter_mechanism};
use culprit_plans::insights::PlanInput;

use crate::plan_capture::{MssqlPlan as Plan, scope};

mod parameters;
mod table_input_loops;
mod table_inputs;

fn insights(plan: &Plan) -> PlanInsights {
    culprit_plans::insights_in(plan, &PlanViewContext { measurement: None, runs: None, insights: None }, scope())
        .unwrap()
}

fn insight_items(plan: &Plan) -> Vec<PlanInsight> {
    insights(plan).items
}

fn rules(plan: &Plan) -> Vec<String> {
    insight_items(plan).into_iter().map(|insight| insight.rule.to_string()).collect()
}

fn redacted(plan: &Plan) -> Plan {
    culprit_plans::redact_plan_in(plan, scope()).unwrap()
}

fn admitted(plan: &Plan) -> PlanInput<'_> {
    scope().open(plan).unwrap()
}

fn mechanism(plan: &Plan) -> Option<RetainedParameterMechanism> {
    let roster = culprit_model::Roster::new([&culprit_mssql_portable::PROFILE], &[&crate::ID]).unwrap();
    retained_parameter_mechanism(AdmittedPlan::resolve(plan, &roster).unwrap())
}

fn node(id: u32, op: &str, kind: NodeKind) -> PlanNode {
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
        est_rows: 1.0,
        est_executions: 1.0,
        act_rows: None,
        act_executions: None,
        rows_read: None,
        table_rows: None,
        subtree_cost: 1.0,
        self_cost: 1.0,
        act_time_ms: None,
        warnings: Vec::new(),
        props: Properties::new(),
        children: Vec::new(),
        runtime: None,
    }
}

fn measured(id: u32, op: &str, kind: NodeKind, estimated: f64, actual: f64, runs: f64) -> PlanNode {
    let mut measured = node(id, op, kind);
    measured.est_rows = estimated;
    measured.act_rows = Some(actual);
    measured.act_executions = Some(runs);
    measured.est_executions = runs.max(1.0);
    measured
}

/// An actual plan of `root`, timed at `ms`, with its costs summed from the bottom.
fn actual(mut root: PlanNode, ms: f64) -> Plan {
    fn sum(node: &mut PlanNode) -> f64 {
        node.subtree_cost = node.self_cost + node.children.iter_mut().map(sum).sum::<f64>();
        node.subtree_cost
    }
    let total_cost = sum(&mut root);
    let mut plan = Plan::new(PortablePlan {
        engine: crate::ID,
        kind: PlanKind::Actual,
        statement: None,
        total_cost,
        root: node(0, "", NodeKind::Other),
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props: [("ElapsedMs".to_owned(), ms.to_string())].into_iter().collect(),
        facts: Default::default(),
        raw: None,
        insights: None,
        view: None,
    })
    .unwrap();
    edit(&mut plan, |plan| plan.root = root);
    plan
}

fn rows_text(rows: f64) -> String {
    if rows >= 10.0 { format::count(rows.round()) } else { format::count((rows * 10.0).round() / 10.0) }
}
