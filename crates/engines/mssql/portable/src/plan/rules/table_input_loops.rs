//! One actual loop that a table-valued parameter feeds can establish repeated access without identifying harmful reuse or an
//! optimal join.

use super::{
    access::{AccessMeasurement, serial_executions},
    *,
};
use culprit_model::native_counters::is_unrounded_count;
use culprit_model::plan_facts::RelationalInputKind;
use culprit_model::{
    PortablePlanRule,
    i18n::{Message, MessageValue, recipe},
    message,
};

const MANY_LOOPS: f64 = 10_000.0;

/// A repeated single-row seek can be an efficient implementation. Require materially more native access per
/// invocation as well as the existing loop-count policy before diagnosing this particular mechanism.
const MIN_ROWS_PER_INNER_EXECUTION: f64 = 100.0;

/// Whether this loop is judged here and not by the shared rule. That one asks for statistics or says that another join is
/// cheaper, which nobody can know of rows that don't come from a stored table.
pub(crate) fn has_relational_input(node: &PlanNode) -> bool {
    node.any(&|node| relational_input_kind(node).is_some())
}

pub(super) fn tvp_loops(cx: &Cx<'_>) -> Vec<Draft> {
    let without_predicate = cx.plan.joins_without_predicate();
    cx.nodes
        .iter()
        .filter(|join| join.kind == NodeKind::Join && join.op.to_ascii_lowercase().starts_with("nested loop"))
        .filter(|join| !without_predicate.contains(&join.id))
        .filter_map(|join| ObservedTvpLoop::from_plan(cx, join).map(|observed| observed.render(cx)))
        .collect()
}

struct ObservedTvpLoop<'a> {
    join: &'a PlanNode,
    outer: &'a PlanNode,
    inner: &'a PlanNode,
    access: AccessMeasurement,
    estimated_output: f64,
    actual_output: f64,
    inner_executions: f64,
    inner_accessed: f64,
}

impl<'a> ObservedTvpLoop<'a> {
    fn from_plan(cx: &Cx<'a>, join: &'a PlanNode) -> Option<Self> {
        let [outer, inner] = join.children.as_slice() else { return None };
        if !direct_inner_access(inner) || !single_serial_path(cx, join) {
            return None;
        }
        let outer = cardinality_preserving_tvp_input(outer)?;
        let access = AccessMeasurement::from_node(cx, outer)?;
        let (estimated_output, actual_output) = access.output_counts()?;
        let inner_executions = serial_executions(inner)?;
        let inner_accessed = inner.facts().access_rows.filter(|rows| rows.is_valid())?.actual_total?;
        if !is_unrounded_count(actual_output)
            || !is_unrounded_count(access.actual_accessed())
            || !is_unrounded_count(inner_accessed)
            || actual_output < MISESTIMATE_FACTOR * estimated_output.max(1.0)
            || inner_executions != actual_output
            || inner_executions < MANY_LOOPS
            || inner_accessed / inner_executions < MIN_ROWS_PER_INNER_EXECUTION
            || inner.act_rows.is_none_or(|rows| !is_unrounded_count(rows) || rows > inner_accessed)
        {
            return None;
        }
        Some(Self { join, outer, inner, access, estimated_output, actual_output, inner_executions, inner_accessed })
    }

    fn render(self, cx: &Cx<'_>) -> Draft {
        let input = what_for(self.outer, cx.policy.grammar());
        let inner = what_for(self.inner, cx.policy.grammar());
        let impact = (cx.subtree(self.inner) + cx.share(self.join)).min(1.0);
        let mut draft = Draft::new(
            PortablePlanRule::NestedLoops.id(),
            InsightArea::Query,
            impact,
            vec![self.join.id, self.outer.id, self.inner.id],
        );
        draft.cap = Severity::Medium;
        draft.title = recipe(|| t!("insight.nested_loops.tvp.title", inner = &inner));
        let mut detail = vec![
            message!(
                "insight.nested_loops.tvp.outer",
                input = &input,
                estimated = format::plan_rows(self.estimated_output),
                actual = format::plan_rows(self.actual_output)
            ),
            self.access.detail(),
            message!(
                "insight.nested_loops.tvp.inner",
                inner = &inner,
                executions = MessageValue::Count(self.inner_executions),
                accessed = format::plan_rows(self.inner_accessed),
                per_execution = format::plan_rows(self.inner_accessed / self.inner_executions)
            ),
        ];
        if self.join.id != cx.plan.root.id
            && let Some(output) = cx.plan.root.act_rows.filter(|rows| is_unrounded_count(*rows))
        {
            detail.push(message!("insight.nested_loops.tvp.result", actual = format::plan_rows(output)));
        }
        detail.push(message!("insight.nested_loops.tvp.limit"));
        draft.detail = Message::paragraph(detail);
        draft.fix = table_inputs::advice(RelationalInputKind::TableValuedParameter, &input);
        draft.verify = message!("insight.nested_loops.tvp.verify");
        draft
    }
}

/// A sort needs its own native population. A scalar with no runtime counters remains unknown: the exact
/// TVP/loop endpoints establish repeated work without assigning rows or executions to the deferred expression.
fn cardinality_preserving_tvp_input(mut node: &PlanNode) -> Option<&PlanNode> {
    let estimate = node.est_rows;
    let mut observed_output = None;
    loop {
        if node.facts().parallel_operator == Some(true)
            || node.facts().estimated_rows_unavailable
            || node.facts().estimated_rows_without_goal.is_some()
            || node.est_rows != estimate
        {
            return None;
        }
        if serial_executions(node) == Some(1.0) {
            let actual = node.act_rows?;
            if observed_output.is_some_and(|previous| previous != actual) {
                return None;
            }
            observed_output = Some(actual);
        } else if !scalar_without_runtime(node) {
            return None;
        }
        if qualified_tvp_scan(node) {
            return Some(node);
        }
        let [child] = node.children.as_slice() else { return None };
        if !matches!(node.kind, NodeKind::Compute | NodeKind::Sort)
            || node.predicate.is_some()
            || node.seek_predicate.is_some()
            || node.object.is_some()
            || node.index.is_some()
        {
            return None;
        }
        node = child;
    }
}

fn scalar_without_runtime(node: &PlanNode) -> bool {
    node.kind == NodeKind::Compute
        && node.facts().parallel_operator == Some(false)
        && node.act_rows.is_none()
        && node.act_executions.is_none()
        && node.facts().serial_execution_count.is_none()
        && node.facts().parallel_threads.is_none()
        && node.facts().access_rows.is_none()
        && node.facts().scan_completion.is_none()
        && node.runtime.is_none()
        && node.act_time_ms.is_none()
        && node.rows_read.is_none()
}

fn qualified_tvp_scan(node: &PlanNode) -> bool {
    node.kind == NodeKind::Scan
        && node.children.is_empty()
        && node.index.is_none()
        && node.seek_predicate.is_none()
        && node
            .facts()
            .relational_input
            .is_some_and(|input| input.qualified_kind() == RelationalInputKind::TableValuedParameter)
        && node.facts().scan_completion.as_ref().is_some_and(|completion| completion.is_single_completed_serial_scan())
}

fn direct_inner_access(node: &PlanNode) -> bool {
    matches!(node.kind, NodeKind::Scan | NodeKind::Seek)
        && node.children.is_empty()
        && node.object.is_some()
        && !has_relational_input(node)
}

fn single_serial_path(cx: &Cx<'_>, join: &PlanNode) -> bool {
    let mut ids = std::collections::BTreeSet::new();
    cx.plan.kind == PlanKind::Actual
        && join.facts().inner_join == Some(true)
        && serial_executions(join) == Some(1.0)
        && cx.nodes.iter().all(|node| ids.insert(node.id))
        && std::iter::once(join).chain(&join.children).all(|node| {
            node.facts().parallel_operator != Some(true) && node.facts().estimated_rows_without_goal.is_none()
        })
        && cx.ancestors(join).all(|parent| {
            matches!(parent.kind, NodeKind::Sort | NodeKind::Aggregate | NodeKind::Compute)
                && parent.facts().parallel_operator != Some(true)
                && parent.facts().estimated_rows_without_goal.is_none()
                && serial_executions(parent) == Some(1.0)
        })
}

#[cfg(test)]
mod tests;
