//! A native representation difference describes this plan's parameter context, not harmful plan reuse.
use super::relational_inputs::{AccessComparison, exact_count, serial_executions};
use super::*;
use culprit_model::i18n::recipe;
use culprit_model::plan::{PlanParameter, PlanParameterComparison, PlanParameterContext};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

mod lookup;
pub(crate) use lookup::{LookupReadComparison, lookup_read_comparison};

pub(super) fn parameter_context_for(input: PlanInput<'_>) -> Option<&PlanParameterContext> {
    let context = input.wire().facts().parameter_context.as_ref()?;
    owns_native_evidence(input, context).then_some(context)
}

/// These fields qualify the serial access and row counters used by parameter advice.
/// Walk the typed projection so an unrelated annotation cannot veto this operator's evidence.
fn owns_access_evidence(input: PlanInput<'_>, node: &PlanNode) -> bool {
    let facts = node.facts();
    owns_native_evidence(
        input,
        &culprit_model::plan::PlanNodeFacts {
            access_rows: facts.access_rows,
            serial_execution_count: facts.serial_execution_count.clone(),
            inner_join: facts.inner_join,
            parallel_operator: facts.parallel_operator,
            parallel_threads: facts.parallel_threads,
            estimated_rows_without_goal: facts.estimated_rows_without_goal,
            ..Default::default()
        },
    )
}

const MAX_PARAMETER_EXAMPLES: usize = 4;

pub(super) fn context(cx: &Cx) -> Vec<Draft> {
    let Some(context) = parameter_context_for(cx.input).filter(|context| context.is_valid()) else {
        return Vec::new();
    };
    if cx.plan.kind != PlanKind::Actual || !has_runtime_evidence(cx) {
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
    let mut concern =
        Draft::new(PortablePlanRule::ParameterContext.id(), InsightArea::Query, 0.0, vec![cx.plan.root.id]);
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
            culprit_model::plan::PlanParameterIssue::UnsupportedUse
                | culprit_model::plan::PlanParameterIssue::AmbiguousUse
                | culprit_model::plan::PlanParameterIssue::UseLimit
                | culprit_model::plan::PlanParameterIssue::MetadataLimit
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

pub(super) struct ParameterAccess<'a> {
    parameter: &'a PlanParameter,
    comparison: AccessComparison,
}

/// The use and both native counts belong to this node. This does not explain why its estimate differed.
pub(super) fn access_mismatch<'a>(cx: &Cx<'a>, node: &PlanNode) -> Option<ParameterAccess<'a>> {
    let access = bound_access_mismatch(cx, node)?;
    (access.parameter.comparison == PlanParameterComparison::DifferentRepresentation
        && access.parameter.integer_values_equal != Some(true))
    .then_some(access)
}

fn bound_access_mismatch<'a>(cx: &Cx<'a>, node: &PlanNode) -> Option<ParameterAccess<'a>> {
    if cx.plan.kind != PlanKind::Actual {
        return None;
    }
    let context = parameter_context_for(cx.input)?;
    let usage = context.uses.iter().find(|usage| usage.node_id == node.id)?;
    if !context.is_valid() {
        return None;
    }
    let parameter = context.parameter(usage)?;
    if node.kind != NodeKind::Seek
        || !owns_access_evidence(cx.input, node)
        || node.facts().relational_input.is_some()
        || serial_executions(node).is_none()
    {
        return None;
    }
    if !cx.node_ids_unique {
        return None;
    }
    if !node.facts().access_rows?.actual_total.is_some_and(exact_count) {
        return None;
    }
    let comparison = AccessComparison::from_node(cx, node)?;
    comparison.underestimated().then_some(ParameterAccess { parameter, comparison })
}

pub(super) fn access_advice() -> Message {
    message!("insight.parameter_context.access_fix")
}

fn parameter_label(parameter: &PlanParameter) -> Message {
    let name = parameter.name.as_deref().expect("a valid comparison requires its native parameter name");
    match parameter.data_type.as_deref() {
        Some(data_type) => message!("insight.parameter_context.named_type", parameter = name, data_type = data_type),
        None => message!("insight.parameter_context.unknown_type", parameter = name),
    }
}

fn has_runtime_evidence(cx: &Cx) -> bool {
    cx.nodes.iter().any(|node| {
        node.act_rows.is_some_and(|rows| rows.is_finite() && rows >= 0.0)
            && node
                .act_executions
                .is_some_and(|executions| executions.is_finite() && executions >= 1.0 && executions.fract() == 0.0)
    })
}
