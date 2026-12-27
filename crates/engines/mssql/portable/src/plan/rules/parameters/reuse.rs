//! Two runs of one statement with the same parameters, one with a cached plan and one with a plan of its own. What the lookups
//! of the cached plan read is an observed comparison of work, never proof that the parameters alone caused it.

use super::*;
use culprit_model::plan::SameInputFinding;

const MIN_READ_REDUCTION: f64 = MANY_RUNS;
const MIN_READ_FACTOR: f64 = 2.0;

struct LookupReadComparison {
    reused_node: u32,
    scan_node: u32,
    executions: f64,
    lookup_reads: f64,
    scan_reads: f64,
    compiled_runtime_equal: bool,
}

/// Both plans are actual ones of the same statement with the same inputs: the shared comparison has proved that.
pub(in crate::plan) fn judge_same_inputs([a, b]: [(&PortablePlan, &str); 2]) -> Option<SameInputFinding> {
    let (comparison, reused_name, scan_name, reversed) = match lookup_read_comparison(a.0, b.0) {
        Some(comparison) => (comparison, a.1, b.1, false),
        None => (lookup_read_comparison(b.0, a.0)?, b.1, a.1, true),
    };
    let LookupReadComparison { reused_node, scan_node, executions, lookup_reads, scan_reads, compiled_runtime_equal } =
        comparison;
    let mut detail = vec![t!(
        "insight.parameter_reuse.detail",
        reused = reused_name,
        scan = scan_name,
        executions = format::count(executions),
        lookup_reads = format::count(lookup_reads),
        scan_reads = format::count(scan_reads)
    )];
    if compiled_runtime_equal {
        detail.push(t!("insight.parameter_reuse.equal_compile_input"));
    }
    detail.push(t!("insight.parameter_reuse.limit"));
    if compiled_runtime_equal {
        detail.push(t!("insight.parameter_reuse.equal_investigation"));
    }
    Some(SameInputFinding {
        title: t!("insight.parameter_reuse.title", reused = reused_name, scan = scan_name),
        detail: detail.join(" "),
        steps: if reversed { [scan_node, reused_node] } else { [reused_node, scan_node] },
    })
}

/// Compare independent operator counters without adding inclusive plan reads or inferring equal elapsed cost.
fn lookup_read_comparison(reused: &PortablePlan, counterpart: &PortablePlan) -> Option<LookupReadComparison> {
    if counterpart.kind != PlanKind::Actual {
        return None;
    }
    let reused_context = Cx::new(reused, &crate::PLAN_POLICY);
    let mut lookups = reused_context.nodes.iter().filter_map(|node| LookupWork::from_plan(&reused_context, node));
    let lookup = lookups.next()?;
    if lookups.next().is_some() {
        return None;
    }
    let counterpart_context = Cx::new(counterpart, &crate::PLAN_POLICY);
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
    let scan_reads = scan.runtime.as_ref()?.logical_reads.filter(|reads| is_unrounded_count(*reads))?;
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

#[cfg(all(test, feature = "plan-codecs"))]
mod tests;
