use culprit_core::{Plan, Result};
use culprit_portable_roster::{AnyNativePlan, ExtendedEventsBatch, PLAN_REGISTRATIONS};

struct NativeOwner;
impl culprit_model::plan::PlanAdmission for NativeOwner {
    fn admit(&self, id: &culprit_core::EngineId) -> culprit_core::ResolveResult<()> {
        if id == &culprit_mysql_portable::ID { Ok(()) } else { Err(culprit_core::EngineRefusal::InvalidSource) }
    }
}

fn scope() -> culprit_plans::PlanScope<'static, AnyNativePlan, ExtendedEventsBatch> {
    culprit_plans::PlanScope { registrations: PLAN_REGISTRATIONS, admission: Some(&NativeOwner) }
}

fn finish(plan: Plan) -> Result<Plan> {
    culprit_plans::finish_in(plan, scope())
}

use culprit_core::{PlanKind, PlanPolicy};
pub(crate) use culprit_mysql_portable::plan::deadlocks;

pub(crate) fn parse_in(
    json: &str,
    kind: PlanKind,
    statement: Option<&str>,
    schema: Option<&str>,
    policy: PlanPolicy,
) -> Result<Plan> {
    finish(Plan::new(culprit_mysql_portable::plan::parse_json_in(json, kind, statement, schema, policy)?)?)
}

pub(crate) fn parse_tree(tree: &str, statement: Option<&str>, schema: Option<&str>) -> Result<Plan> {
    finish(Plan::new(culprit_mysql_portable::plan::parse_tree(tree, statement, schema)?)?)
}

pub(crate) fn redact(plan: &Plan) -> Result<Plan> {
    culprit_plans::redact_plan_in(plan, scope())
}

pub(crate) fn progress(plan: &Plan) -> Vec<culprit_core::NodeProgress> {
    use culprit_core::{NodeProgress, NodeState};
    plan.nodes()
        .into_iter()
        .filter(|n| n.props.contains_key("rows"))
        .filter_map(|n| {
            let loops = n.act_executions?;
            let state = if loops == 0.0 { NodeState::Pending } else { NodeState::Running };
            Some(NodeProgress {
                node_id: n.id,
                state,
                rows: if loops == 0.0 { Some(0.0) } else { n.rows_read },
                est_rows: n
                    .props
                    .get("rows")
                    .and_then(|rows| rows.parse::<f64>().ok())
                    .map(|rows| rows * n.est_executions),
                elapsed_ms: n.act_time_ms,
                cpu_ms: None,
                logical_reads: n.runtime.as_ref().and_then(|r| r.logical_reads),
            })
        })
        .collect()
}
