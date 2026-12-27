use super::access::{AccessMeasurement, differs_materially, serial_executions};
use super::*;
use culprit_model::native_counters::is_unrounded_count;
use culprit_model::plan_facts::{PlanParameter, PlanParameterComparison, PlanParameterIssue};
use culprit_model::{
    i18n::{Message, MessageValue, recipe},
    message,
};

#[cfg(not(target_arch = "wasm32"))]
pub(super) mod retained;
pub(super) mod reuse;

pub(super) struct ParameterAccess<'a> {
    parameter: &'a PlanParameter,
    comparison: AccessMeasurement,
}

const MAX_PARAMETER_EXAMPLES: usize = 4;

/// A native representation difference describes this plan's parameter context, not harmful plan reuse.
pub(super) fn context(cx: &Cx<'_>) -> Vec<Draft> {
    let Some(context) = cx.plan.facts.parameter_context.as_ref().filter(|context| context.is_valid()) else {
        return Vec::new();
    };
    if cx.plan.kind != PlanKind::Actual || !cx.nodes.iter().any(|node| node.has_run()) {
        return Vec::new();
    }
    let differences: Vec<_> = context
        .parameters
        .iter()
        .filter(|parameter| parameter.comparison == PlanParameterComparison::DifferentRepresentation)
        .collect();
    if differences.is_empty() {
        return Vec::new();
    }
    let examples: Vec<_> =
        differences.iter().take(MAX_PARAMETER_EXAMPLES).map(|parameter| parameter_label(parameter)).collect();
    let mut concern = Draft::new(MssqlPlanRule::ParameterContext.id(), InsightArea::Query, 0.0, vec![cx.plan.root.id]);
    concern.fixed_weight = true;
    concern.cap = Severity::Low;
    concern.title = recipe(|| t!("insight.parameter_context.title"));
    let mut detail = vec![message!(
        "insight.parameter_context.detail",
        count = MessageValue::Count(differences.len() as f64),
        parameters = Message::list(examples)
    )];
    if let Some(cached) = context.retrieved_from_cache {
        detail.push(if cached {
            message!("insight.parameter_context.cache.used")
        } else {
            message!("insight.parameter_context.cache.not_used")
        });
    }
    for parameter in differences.iter().take(MAX_PARAMETER_EXAMPLES) {
        if let Some(equal) = parameter.integer_values_equal {
            detail.push(if equal {
                message!("insight.parameter_context.integer.same", parameter = parameter_label(parameter))
            } else {
                message!("insight.parameter_context.integer.different", parameter = parameter_label(parameter))
            });
        }
    }
    let nodes = access_details(cx, &mut detail);
    if !nodes.is_empty() {
        concern.nodes = nodes;
    }
    if context.issues.iter().any(|issue| {
        matches!(
            issue,
            PlanParameterIssue::UnsupportedUse
                | PlanParameterIssue::AmbiguousUse
                | PlanParameterIssue::UseLimit
                | PlanParameterIssue::MetadataLimit
        )
    }) {
        detail.push(message!("insight.parameter_context.binding_withheld"));
    }
    concern.detail = Message::paragraph(detail);
    concern.fix = message!("insight.parameter_context.fix");
    concern.verify = message!("insight.parameter_context.verify");
    vec![concern]
}

fn access_details(cx: &Cx<'_>, detail: &mut Vec<Message>) -> Vec<u32> {
    let accesses = cx
        .nodes
        .iter()
        .filter_map(|node| access_mismatch(cx, node).map(|access| (*node, access)))
        .take(MAX_PARAMETER_EXAMPLES)
        .collect::<Vec<_>>();
    for (node, access) in &accesses {
        detail.push(message!(
            "insight.parameter_context.access",
            operator_id = MessageValue::Digits(node.id.to_string()),
            parameter = parameter_label(access.parameter)
        ));
        detail.push(access.comparison.detail());
    }
    accesses.iter().map(|(node, _)| node.id).collect()
}

/// A step that read far more than expected with a parameter whose value differed from the one the plan was made for.
pub(super) fn access_mismatch<'a>(cx: &Cx<'a>, node: &PlanNode) -> Option<ParameterAccess<'a>> {
    let access = bound_access_mismatch(cx, node)?;
    (access.parameter.comparison == PlanParameterComparison::DifferentRepresentation
        && access.parameter.integer_values_equal != Some(true))
    .then_some(access)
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
    if !node.facts().access_rows?.actual_total.is_some_and(is_unrounded_count) {
        return None;
    }
    let comparison = AccessMeasurement::from_node(cx, node)?;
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
            let comparison = AccessMeasurement::from_node(cx, node)?;
            (overestimated_complete_input(&comparison) && cx.ancestors(node).any(|parent| parent.id == memory))
                .then_some(GrantInput { node, comparison })
        })
        .max_by(|left, right| left.comparison.estimated_accessed().total_cmp(&right.comparison.estimated_accessed()))
}

const MIN_LOOKUP_LOGICAL_READS: f64 = MANY_RUNS;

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
        let logical_reads = lookup.runtime.as_ref()?.logical_reads.filter(|reads| is_unrounded_count(*reads))?;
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
