use super::*;
use culprit_model::plan::access::{AccessMeasurement, differs_materially, exact_count, serial_executions};
use culprit_model::plan_facts::PlanParameter;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

#[cfg(not(target_arch = "wasm32"))]
pub(super) mod retained;

pub(super) struct ParameterAccess<'a> {
    parameter: &'a PlanParameter,
    comparison: AccessMeasurement,
}

/// The use and both native counts belong to this node. This does not explain why its estimate differed.
fn bound_access_mismatch<'a>(cx: &Cx<'a>, node: &PlanNode) -> Option<ParameterAccess<'a>> {
    if cx.plan.kind != PlanKind::Actual {
        return None;
    }
    let context = cx.plan.facts.parameter_context.as_ref()?;
    let usage = context.uses.iter().find(|usage| usage.node_id == node.id)?;
    if !context.is_valid() {
        return None;
    }
    let parameter = context.parameter(usage)?;
    if node.kind != NodeKind::Seek || node.facts().relational_input.is_some() || serial_executions(node).is_none() {
        return None;
    }
    if !cx.node_ids_unique {
        return None;
    }
    if !node.facts().access_rows?.actual_total.is_some_and(exact_count) {
        return None;
    }
    let comparison = AccessMeasurement::from_node(cx.plan, cx.node_ids_unique, node, cx.ancestors(node))?;
    comparison.underestimated().then_some(ParameterAccess { parameter, comparison })
}

fn parameter_label(parameter: &PlanParameter) -> Message {
    let name = parameter.name.as_deref().expect("a valid comparison requires its native parameter name");
    match parameter.data_type.as_deref() {
        Some(data_type) => message!("insight.parameter_context.named_type", parameter = name, data_type = data_type),
        None => message!("insight.parameter_context.unknown_type", parameter = name),
    }
}

fn overestimated_complete_input(access: &AccessMeasurement) -> bool {
    let estimated = access.estimated_accessed();
    let actual = access.actual_accessed();
    access.completed_input()
        && estimated >= culprit_model::plan::MISESTIMATE_MIN_ROWS
        && estimated > actual
        && differs_materially(estimated, actual)
}

pub(super) struct GrantInput<'a> {
    pub(super) node: &'a PlanNode,
    comparison: AccessMeasurement,
}

impl GrantInput<'_> {
    pub(super) fn detail(&self, grammar: &culprit_model::GrammarProfile) -> Message {
        message!(
            "insight.memory_grant.tvp.input",
            input = what_for(self.node, grammar),
            estimated = format::plan_rows(self.comparison.estimated_accessed()),
            actual = format::plan_rows(self.comparison.actual_accessed())
        )
    }
}

/// The native completion and path checks are shared with input-cardinality explanations. A TOP, seek, repeated
/// or parallel access cannot turn rows touched into the whole TVP. A separate memory-consuming branch cannot
/// establish a grant relationship to this input; even the same branch remains a candidate, not a sizing proof.
pub(super) fn oversized_grant_input<'a>(cx: &Cx<'a>) -> Option<GrantInput<'a>> {
    let memory = memory::memory_node(cx)?;
    cx.nodes
        .iter()
        .filter_map(|node| {
            let comparison = AccessMeasurement::from_node(cx.plan, cx.node_ids_unique, node, cx.ancestors(node))?;
            (overestimated_complete_input(&comparison) && cx.ancestors(node).any(|parent| parent.id == memory))
                .then_some(GrantInput { node, comparison })
        })
        .max_by(|left, right| left.comparison.estimated_accessed().total_cmp(&right.comparison.estimated_accessed()))
}

const MIN_LOOKUP_LOGICAL_READS: f64 = MANY_RUNS;
const MIN_READ_REDUCTION: f64 = MANY_RUNS;
const MIN_READ_FACTOR: f64 = 2.0;

pub struct LookupReadComparison {
    pub reused_node: u32,
    pub scan_node: u32,
    pub executions: f64,
    pub lookup_reads: f64,
    pub scan_reads: f64,
    pub compiled_runtime_equal: bool,
}

/// Compare independent operator counters without adding inclusive plan reads or inferring equal elapsed cost.
pub fn lookup_read_comparison(
    reused: &PortablePlan,
    counterpart: &PortablePlan,
    policy: &'static PlanPolicy,
) -> Option<LookupReadComparison> {
    if reused.engine != crate::ID
        || counterpart.engine != crate::ID
        || *policy.id != crate::ID
        || counterpart.kind != PlanKind::Actual
    {
        return None;
    }
    let reused_context = Cx::new(reused, policy);
    let mut lookups = reused_context.nodes.iter().filter_map(|node| LookupWork::from_plan(&reused_context, node));
    let lookup = lookups.next()?;
    if lookups.next().is_some() {
        return None;
    }
    let counterpart_context = Cx::new(counterpart, policy);
    let mut accesses = counterpart_context
        .nodes
        .iter()
        .filter(|node| matches!(node.kind, NodeKind::Scan | NodeKind::Seek | NodeKind::Lookup));
    let scan = accesses.next()?;
    if accesses.next().is_some()
        || scan.kind != NodeKind::Scan
        || !scan.children.is_empty()
        || scan.names.relation != lookup.lookup.names.relation
        || scan.names.alias != lookup.lookup.names.alias
        || scan.facts().parallel_operator != Some(false)
        || scan.facts().estimated_rows_without_goal.is_some()
        || serial_executions(scan) != Some(1.0)
        || scan.act_rows != Some(lookup.actual)
        || !non_repeating_ancestors(&counterpart_context, scan)
    {
        return None;
    }
    let scan_reads = scan.runtime.as_ref()?.logical_reads.filter(|reads| exact_count(*reads))?;
    if lookup.logical_reads - scan_reads < MIN_READ_REDUCTION || lookup.logical_reads < MIN_READ_FACTOR * scan_reads {
        return None;
    }
    Some(LookupReadComparison {
        reused_node: lookup.lookup.id,
        scan_node: scan.id,
        executions: lookup.executions,
        lookup_reads: lookup.logical_reads,
        scan_reads,
        compiled_runtime_equal: lookup.parameter.integer_values_equal?,
    })
}

pub(super) struct LookupWork<'a> {
    pub(super) parameter: &'a PlanParameter,
    join: &'a PlanNode,
    pub(super) lookup: &'a PlanNode,
    estimated: f64,
    actual: f64,
    executions: f64,
    logical_reads: f64,
}

impl<'a> LookupWork<'a> {
    pub(super) fn from_plan(cx: &Cx<'a>, lookup: &'a PlanNode) -> Option<Self> {
        let context = cx.plan.facts.parameter_context.as_ref()?;
        if context.retrieved_from_cache != Some(true) {
            return None;
        }
        let join = cx.parent(lookup)?;
        let [seek, inner] = join.children.as_slice() else { return None };
        if inner.id != lookup.id || !qualified_pair(cx, join, seek, lookup) {
            return None;
        }
        let access = bound_access_mismatch(cx, seek)?;
        access.parameter.integer_values_equal?;
        let (estimated, actual) = access.comparison.output_counts()?;
        let executions = serial_executions(lookup)?;
        let logical_reads = lookup.runtime.as_ref()?.logical_reads.filter(|reads| exact_count(*reads))?;
        if actual < MANY_RUNS
            || actual < MISESTIMATE_FACTOR * estimated.max(1.0)
            || access.comparison.actual_accessed() != actual
            || executions != actual
            || lookup.act_rows != Some(actual)
            || join.act_rows != Some(actual)
            || logical_reads < MIN_LOOKUP_LOGICAL_READS
        {
            return None;
        }
        Some(Self { parameter: access.parameter, join, lookup, estimated, actual, executions, logical_reads })
    }

    pub(super) fn enrich(self, mut draft: Draft) -> Draft {
        // Equal values can qualify a measured work comparison, but cannot acquire parameter-change advice.
        if self.parameter.integer_values_equal != Some(false) {
            return draft;
        }
        draft.nodes.push(self.join.id);
        draft.detail = Message::paragraph(vec![
            draft.detail,
            message!(
                "insight.parameter_lookup.detail",
                parameter = parameter_label(self.parameter),
                estimated = format::plan_rows(self.estimated),
                actual = format::plan_rows(self.actual),
                operator_id = MessageValue::Digits(self.lookup.id.to_string()),
                executions = MessageValue::Count(self.executions),
                reads = MessageValue::Count(self.logical_reads)
            ),
            message!("insight.parameter_lookup.limit"),
        ]);
        draft.fix = message!("insight.parameter_lookup.fix", covering = draft.fix);
        draft.verify = message!("insight.parameter_lookup.verify");
        draft
    }
}

fn qualified_pair(cx: &Cx<'_>, join: &PlanNode, seek: &PlanNode, lookup: &PlanNode) -> bool {
    join.kind == NodeKind::Join
        && join.op == "Nested Loops"
        && join.facts().inner_join == Some(true)
        && serial_executions(join) == Some(1.0)
        && serial_executions(seek) == Some(1.0)
        && lookup.kind == NodeKind::Lookup
        && lookup.children.is_empty()
        && seek.children.is_empty()
        && lookup.index.is_some()
        && seek.index.is_some()
        && seek.predicate.is_none()
        && lookup.predicate.is_none()
        && lookup.seek_predicate.is_some()
        && same_native_relation(cx, seek, lookup)
        && [join, seek, lookup].into_iter().all(|node| {
            node.facts().parallel_operator == Some(false) && node.facts().estimated_rows_without_goal.is_none()
        })
        && non_repeating_ancestors(cx, join)
}

fn non_repeating_ancestors(cx: &Cx<'_>, node: &PlanNode) -> bool {
    cx.ancestors(node).all(|node| {
        matches!(node.kind, NodeKind::Aggregate | NodeKind::Sort | NodeKind::Compute)
            && node.facts().parallel_operator == Some(false)
            && node.facts().estimated_rows_without_goal.is_none()
            && serial_executions(node) == Some(1.0)
    })
}

fn same_native_relation(cx: &Cx<'_>, seek: &PlanNode, lookup: &PlanNode) -> bool {
    let Some(alias) = seek.names.alias.as_ref() else { return false };
    lookup.names.same_relation_binding(&seek.names)
        && !cx.nodes.iter().any(|node| {
            node.id != seek.id
                && node.id != lookup.id
                && node.names.relation.is_some()
                && node.names.alias.as_ref() == Some(alias)
        })
}
