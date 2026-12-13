//! A native representation difference describes this plan's parameter context, not harmful plan reuse.
use super::relational_inputs::{AccessComparison, exact_count, serial_executions};
use super::*;
use culprit_model::plan::{PlanParameter, PlanParameterComparison, PlanParameterContext};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

mod lookup;
pub(super) use lookup::LookupWork;
pub(crate) use lookup::{LookupReadComparison, lookup_read_comparison};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetainedParameterMechanism {
    CachedLookup { lookup_nodes: std::collections::BTreeSet<u32> },
    UnderestimatedSeek { seek_nodes: std::collections::BTreeSet<u32> },
    CachedSelectiveScan { scan_nodes: std::collections::BTreeSet<u32> },
}

/// Qualified operator-work mismatch on an actual plan whose recorded runtime parameters differ from compilation.
/// Healthy variants, formatting-only differences for equal integers, and unused parameters return `None`.
/// Interpret retained parameter evidence under the plan's admitted policy.
pub fn retained_parameter_mechanism_in(view: PlanInput<'_>) -> Option<RetainedParameterMechanism> {
    retained_parameter_mechanism_for(view)
}

fn retained_parameter_mechanism_for(input: PlanInput<'_>) -> Option<RetainedParameterMechanism> {
    let plan = input.wire();
    if plan.kind != PlanKind::Actual {
        return None;
    }
    let context = parameter_context_for(input).filter(|context| context.is_valid())?;
    let cx = Cx::from_input(input);
    if !cx.node_ids_unique || !has_runtime_evidence(&cx) {
        return None;
    }
    let lookup_nodes: std::collections::BTreeSet<u32> = cx
        .nodes
        .iter()
        .filter_map(|node| LookupWork::from_plan(&cx, node))
        .filter(|work| work.parameter.integer_values_equal == Some(false))
        .map(|work| work.lookup.id)
        .collect();
    if !lookup_nodes.is_empty() {
        return Some(RetainedParameterMechanism::CachedLookup { lookup_nodes });
    }
    let seek_nodes: std::collections::BTreeSet<u32> =
        cx.nodes.iter().filter_map(|node| access_mismatch(&cx, node).map(|_| node.id)).collect();
    if !seek_nodes.is_empty() {
        return Some(RetainedParameterMechanism::UnderestimatedSeek { seek_nodes });
    }
    if context.retrieved_from_cache != Some(true)
        || context.issues.iter().any(|issue| {
            matches!(
                issue,
                culprit_model::plan::PlanParameterIssue::AmbiguousUse
                    | culprit_model::plan::PlanParameterIssue::DuplicateName
                    | culprit_model::plan::PlanParameterIssue::InvalidMetadata
                    | culprit_model::plan::PlanParameterIssue::UnboundStatement
            )
        })
    {
        return None;
    }
    let scan_nodes: std::collections::BTreeSet<u32> =
        cx.nodes.iter().filter(|node| cached_selective_scan(input, node, context)).map(|node| node.id).collect();
    (!scan_nodes.is_empty()).then_some(RetainedParameterMechanism::CachedSelectiveScan { scan_nodes })
}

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

fn cached_selective_scan(input: PlanInput<'_>, node: &PlanNode, context: &PlanParameterContext) -> bool {
    if node.kind != NodeKind::Scan
        || !node.children.is_empty()
        || !owns_access_evidence(input, node)
        || node.facts().relational_input.is_some()
        || node.facts().parallel_operator == Some(true)
        || node.facts().estimated_rows_without_goal.is_some()
        || serial_executions(node) != Some(1.0)
    {
        return false;
    }
    let Some(predicate) = node.predicate.as_deref() else { return false };
    let bound_different_integer = context.parameters.iter().any(|parameter| {
        parameter.comparison == PlanParameterComparison::DifferentRepresentation
            && parameter.integer_values_equal == Some(false)
            && parameter.name.as_deref().is_some_and(|name| predicate_mentions_parameter(predicate, name))
    });
    if !bound_different_integer {
        return false;
    }
    let Some(actual_accessed) = node.facts().access_rows.and_then(|rows| rows.actual_total).filter(|v| exact_count(*v))
    else {
        return false;
    };
    let Some(actual_output) = node.act_rows.filter(|v| exact_count(*v)) else { return false };
    actual_accessed >= MANY_RUNS
        && actual_accessed >= MISESTIMATE_FACTOR * actual_output.max(1.0)
        && node.est_rows.is_finite()
        && node.est_rows >= MISESTIMATE_FACTOR * actual_output.max(1.0)
}

fn predicate_mentions_parameter(predicate: &str, parameter_name: &str) -> bool {
    if parameter_name.is_empty() {
        return false;
    }
    let bytes = predicate.as_bytes();
    let needle = parameter_name.as_bytes();
    predicate.match_indices(parameter_name).any(|(start, _)| {
        let before_ok = start == 0 || !is_ident_char(bytes[start - 1]);
        let end = start + needle.len();
        let after_ok = end == bytes.len() || !is_ident_char(bytes[end]);
        before_ok && after_ok
    })
}

fn is_ident_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'@' | b'#' | b'$')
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
    concern.title = t!("insight.parameter_context.title");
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
