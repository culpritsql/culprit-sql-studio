use culprit_model::{
    EngineId, EngineRefusal, PlanPolicy, ResolveResult, Result,
    plan::{NoNativePlanFacts, PlanAdmission, PlanKind, PlanRegistration, PlanWire},
};
use culprit_mysql_portable::plan::{CODEC_MYSQL_JSON, CODEC_MYSQL_TREE, DEADLOCK_INNODB_STATUS, PLAN_HOOKS};

pub type MysqlPlan = PlanWire<NoNativePlanFacts>;

struct NativeOwner;
impl PlanAdmission for NativeOwner {
    fn admit(&self, id: &EngineId) -> ResolveResult<()> {
        if id == &culprit_mysql_portable::ID { Ok(()) } else { Err(EngineRefusal::InvalidSource) }
    }
}

static PLAN_REGISTRATIONS: &[PlanRegistration<NoNativePlanFacts, EngineId>] = &[PlanRegistration {
    id: &culprit_mysql_portable::ID,
    policy: &culprit_mysql_portable::PLAN_POLICY,
    codecs: &[CODEC_MYSQL_JSON, CODEC_MYSQL_TREE],
    deadlocks: &[DEADLOCK_INNODB_STATUS],
    events: &[],
    hooks: PLAN_HOOKS,
}];

fn scope() -> culprit_plans::PlanScope<'static, NoNativePlanFacts, EngineId> {
    culprit_plans::PlanScope { registrations: PLAN_REGISTRATIONS, admission: Some(&NativeOwner) }
}

fn finish(plan: MysqlPlan) -> Result<MysqlPlan> {
    culprit_plans::finish_in(plan, scope())
}

pub use culprit_mysql_portable::plan::deadlocks;

pub fn parse_in(
    json: &str,
    kind: PlanKind,
    statement: Option<&str>,
    schema: Option<&str>,
    policy: PlanPolicy,
) -> Result<MysqlPlan> {
    finish(MysqlPlan::new(culprit_mysql_portable::plan::parse_json_in(json, kind, statement, schema, policy)?)?)
}

pub fn parse_tree(tree: &str, statement: Option<&str>, schema: Option<&str>) -> Result<MysqlPlan> {
    finish(MysqlPlan::new(culprit_mysql_portable::plan::parse_tree(tree, statement, schema)?)?)
}

pub fn redact(plan: &MysqlPlan) -> Result<MysqlPlan> {
    culprit_plans::redact_plan_in(plan, scope())
}

pub fn progress(plan: &MysqlPlan) -> Vec<culprit_model::actual::NodeProgress> {
    use culprit_model::actual::{NodeProgress, NodeState};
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
                fraction: None,
                over_estimate: None,
            })
        })
        .collect()
}
