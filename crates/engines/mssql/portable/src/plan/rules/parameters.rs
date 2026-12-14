use super::*;
use culprit_model::plan_facts::{PlanParameter, PlanParameterComparison, PlanParameterContext};
use culprit_model::{engine_access::PlanView, plan::NativePlanFacts};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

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
    let scan_nodes: std::collections::BTreeSet<u32> =
        cx.nodes.iter().filter(|node| cached_selective_scan(node, context)).map(|node| node.id).collect();
    (!scan_nodes.is_empty()).then_some(RetainedParameterMechanism::CachedSelectiveScan { scan_nodes })
}

fn cached_selective_scan(node: &PlanNode, context: &PlanParameterContext) -> bool {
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

pub(super) struct ParameterAccess<'a> {
    parameter: &'a PlanParameter,
    comparison: AccessComparison,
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
    let comparison = AccessComparison::from_node(cx, node)?;
    comparison.underestimated().then_some(ParameterAccess { parameter, comparison })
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

pub(super) struct AccessComparison {
    estimated: f64,
    actual: f64,
    estimated_output: Option<f64>,
    actual_output: Option<f64>,
    completed_input: bool,
}

impl AccessComparison {
    pub(super) fn from_node(cx: &Cx, node: &PlanNode) -> Option<Self> {
        let access = node.facts().access_rows.filter(|access| access.is_valid())?;
        let executions =
            node.act_executions.filter(|value| value.is_finite() && *value >= 1.0 && value.fract() == 0.0)?;
        // Worker totals remain useful raw evidence, but repeated parallel execution scope is not established by
        // summing worker invocation counts. Do not normalize that population as serial operator executions.
        if !matches!(node.kind, NodeKind::Scan | NodeKind::Seek) || node.facts().parallel_threads.is_some() {
            return None;
        }
        let estimated = access.estimated_per_execution? * executions;
        let actual = access.actual_total?;
        let estimated_output = (!node.facts().estimated_rows_unavailable).then_some(node.est_rows * executions);
        let actual_output = node.act_rows;
        let invalid_output = |output: Option<f64>, accessed: f64| {
            output.is_some_and(|value| !value.is_finite() || value < 0.0 || value > accessed)
        };
        if ![estimated, actual].into_iter().all(|value| value.is_finite() && value >= 0.0)
            || invalid_output(estimated_output, estimated)
            || invalid_output(actual_output, actual)
        {
            return None;
        }
        let completed_input = completed_tvp_input(cx, node, actual, actual_output);
        Some(Self { estimated, actual, estimated_output, actual_output, completed_input })
    }

    pub(super) fn output_counts(&self) -> Option<(f64, f64)> {
        self.estimated_output.zip(self.actual_output)
    }

    pub(super) fn actual_accessed(&self) -> f64 {
        self.actual
    }

    pub(super) fn overestimated_complete_input(&self) -> bool {
        self.completed_input
            && self.estimated >= culprit_model::plan::MISESTIMATE_MIN_ROWS
            && self.estimated > self.actual
            && differs_materially(self.estimated, self.actual)
    }

    fn underestimated(&self) -> bool {
        self.actual > self.estimated
            && self.actual >= culprit_model::plan::MISESTIMATE_MIN_ROWS
            && differs_materially(self.estimated, self.actual)
    }
}
fn exact_observed_rows(rows: f64) -> bool {
    rows.is_finite() && rows >= 0.0 && rows <= (1u64 << 53) as f64 && rows.fract() == 0.0
}

/// EOF proves only this native operator exhausted its stream. Input size additionally needs one complete serial
/// TVP table scan, actual before-filter counts, and an enclosing path without repetition or early-stop semantics.
fn completed_tvp_input(cx: &Cx, node: &PlanNode, accessed: f64, output: Option<f64>) -> bool {
    use culprit_model::plan_facts::RelationalInputKind;
    cx.plan.kind == PlanKind::Actual
        && cx.node_ids_unique
        && node
            .facts()
            .relational_input
            .is_some_and(|input| input.qualified_kind() == RelationalInputKind::TableValuedParameter)
        && node.kind == NodeKind::Scan
        && node.index.is_none()
        && node.seek_predicate.is_none()
        && node.children.is_empty()
        && node.act_executions == Some(1.0)
        && node.facts().estimated_rows_without_goal.is_none()
        && node.facts().scan_completion.as_ref().is_some_and(|completion| completion.is_single_completed_serial_scan())
        && exact_observed_rows(accessed)
        && output.is_some_and(exact_observed_rows)
        && complete_input_path(cx, node)
}

fn complete_input_path(cx: &Cx, input: &PlanNode) -> bool {
    let mut child = input.id;
    for parent in cx.ancestors(input) {
        if parent.facts().estimated_rows_without_goal.is_some()
            || parent.facts().parallel_operator == Some(true)
            || serial_executions(parent) != Some(1.0)
            || !consumes_complete_input(parent, child)
        {
            return false;
        }
        child = parent.id;
    }
    true
}

fn consumes_complete_input(parent: &PlanNode, child: u32) -> bool {
    match parent.kind {
        NodeKind::Sort | NodeKind::Aggregate | NodeKind::Compute => {
            matches!(parent.children.as_slice(), [input] if input.id == child)
        }
        NodeKind::Join => {
            parent.facts().hash_build_input == Some(child)
                && parent.facts().inner_join == Some(true)
                && parent.facts().parallel_operator == Some(false)
                && parent.children.len() == 2
                && parent.children.iter().any(|input| input.id == child)
                && parent.children.iter().all(|input| {
                    input.facts().parallel_operator == Some(false)
                        && input.facts().estimated_rows_without_goal.is_none()
                        && serial_executions(input) == Some(1.0)
                })
        }
        _ => false,
    }
}

const MAX_EXACT_COUNT: u64 = (1 << 53) - 1;

/// The source-issued count is exact native text. Binary64 totals are comparable only within its integer range,
/// and an embedder's contradictory worker/output facts cannot turn it into stronger serial evidence.
pub(super) fn serial_executions(node: &PlanNode) -> Option<f64> {
    let native = node.facts().serial_execution_count.as_deref()?;
    let count = native.parse::<u64>().ok()?;
    (count > 0
        && count <= MAX_EXACT_COUNT
        && count.to_string() == native
        && node.act_executions == Some(count as f64)
        && node.facts().parallel_threads.is_none()
        && node.act_rows.is_some_and(exact_count))
    .then_some(count as f64)
}

pub(super) fn exact_count(value: f64) -> bool {
    value.is_finite() && value >= 0.0 && value <= MAX_EXACT_COUNT as f64 && value.fract() == 0.0
}

fn differs_materially(left: f64, right: f64) -> bool {
    let smaller = left.min(right);
    let larger = left.max(right);
    larger > 0.0 && (smaller == 0.0 || larger / smaller >= culprit_model::plan::MISESTIMATE_FACTOR)
}

pub(super) struct GrantInput<'a> {
    pub(super) node: &'a PlanNode,
    comparison: AccessComparison,
}

impl GrantInput<'_> {
    pub(super) fn detail(&self, grammar: &culprit_model::GrammarProfile) -> Message {
        message!(
            "insight.memory_grant.tvp.input",
            input = what_for(self.node, grammar),
            estimated = format::plan_rows(self.comparison.estimated),
            actual = format::plan_rows(self.comparison.actual)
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
            let comparison = AccessComparison::from_node(cx, node)?;
            (comparison.overestimated_complete_input() && cx.ancestors(node).any(|parent| parent.id == memory))
                .then_some(GrantInput { node, comparison })
        })
        .max_by(|left, right| left.comparison.estimated.total_cmp(&right.comparison.estimated))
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
