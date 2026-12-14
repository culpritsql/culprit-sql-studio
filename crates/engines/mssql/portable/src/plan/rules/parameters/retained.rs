//! Parameter evidence for retained native observations.

use super::*;
use crate::plan::sql::{includes_parameter, parameter_name};
use culprit_model::plan_facts::{PlanParameterComparison, PlanParameterContext};
use culprit_model::{GrammarProfile, sql::lexer::readings_for_grammar};
use culprit_model::{engine_access::PlanView, plan::NativePlanFacts};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetainedParameterMechanism {
    CachedLookup { lookup_nodes: std::collections::BTreeSet<u32> },
    UnderestimatedSeek { seek_nodes: std::collections::BTreeSet<u32> },
    CachedSelectiveScan { scan_nodes: std::collections::BTreeSet<u32> },
}

/// A differing representation only supports advice with qualified runtime work
/// on an actual SQL Server plan. Resolve the plan's policy before interpreting it.
pub fn retained_parameter_mechanism<F: NativePlanFacts>(view: PlanView<'_, F>) -> Option<RetainedParameterMechanism> {
    let plan = view.wire().portable();
    if plan.kind != PlanKind::Actual || view.id() != crate::ID {
        return None;
    }
    let policy = view.policy();
    let context = plan.facts.parameter_context.as_ref().filter(|context| context.is_valid())?;
    let cx = Cx::new(plan, &policy);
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
    let seek_nodes: std::collections::BTreeSet<u32> = cx
        .nodes
        .iter()
        .filter_map(|node| {
            let access = bound_access_mismatch(&cx, node)?;
            (access.parameter.comparison == PlanParameterComparison::DifferentRepresentation
                && access.parameter.integer_values_equal != Some(true))
            .then_some(node.id)
        })
        .collect();
    if !seek_nodes.is_empty() {
        return Some(RetainedParameterMechanism::UnderestimatedSeek { seek_nodes });
    }
    if context.retrieved_from_cache != Some(true)
        || context.issues.iter().any(|issue| {
            matches!(
                issue,
                culprit_model::plan_facts::PlanParameterIssue::AmbiguousUse
                    | culprit_model::plan_facts::PlanParameterIssue::DuplicateName
                    | culprit_model::plan_facts::PlanParameterIssue::InvalidMetadata
                    | culprit_model::plan_facts::PlanParameterIssue::UnboundStatement
            )
        })
    {
        return None;
    }
    let scan_nodes: std::collections::BTreeSet<u32> = cx
        .nodes
        .iter()
        .filter(|node| cached_selective_scan(node, context, policy.grammar()))
        .map(|node| node.id)
        .collect();
    (!scan_nodes.is_empty()).then_some(RetainedParameterMechanism::CachedSelectiveScan { scan_nodes })
}

fn has_runtime_evidence(cx: &Cx) -> bool {
    cx.nodes.iter().any(|node| {
        node.act_rows.is_some_and(|rows| rows.is_finite() && rows >= 0.0)
            && node
                .act_executions
                .is_some_and(|executions| executions.is_finite() && executions >= 1.0 && executions.fract() == 0.0)
    })
}

fn cached_selective_scan(node: &PlanNode, context: &PlanParameterContext, grammar: &GrammarProfile) -> bool {
    if node.kind != NodeKind::Scan
        || !node.children.is_empty()
        || node.facts().relational_input.is_some()
        || node.facts().parallel_operator == Some(true)
        || node.facts().estimated_rows_without_goal.is_some()
        || serial_executions(node) != Some(1.0)
    {
        return false;
    }
    let Some(predicate) = node.predicate.as_deref() else { return false };
    let Some(actual_accessed) = node.facts().access_rows.and_then(|rows| rows.actual_total).filter(|v| exact_count(*v))
    else {
        return false;
    };
    let Some(actual_output) = node.act_rows.filter(|v| exact_count(*v)) else { return false };
    actual_accessed >= MANY_RUNS
        && actual_accessed >= MISESTIMATE_FACTOR * actual_output.max(1.0)
        && node.est_rows.is_finite()
        && node.est_rows >= MISESTIMATE_FACTOR * actual_output.max(1.0)
        && differing_input(predicate, context, grammar)
}

fn differing_input(predicate: &str, context: &PlanParameterContext, grammar: &GrammarProfile) -> bool {
    let Ok(readings) = readings_for_grammar(predicate, grammar) else { return false };
    !readings.is_empty()
        && context.parameters.iter().any(|parameter| {
            parameter.comparison == PlanParameterComparison::DifferentRepresentation
                && parameter.integer_values_equal == Some(false)
                && parameter.name.as_deref().is_some_and(|name| {
                    parameter_name(name) && readings.iter().all(|tokens| includes_parameter(tokens, name))
                })
        })
}
