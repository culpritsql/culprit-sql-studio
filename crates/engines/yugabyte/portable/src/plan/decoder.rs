use std::collections::BTreeMap;

use culprit_model::{
    Error, PlanPolicy, Result,
    plan::{
        GUESSED_SELECTIVITY, ParsedPlan, PlanCodec, PlanKind, PlanNode, PortablePlan, Probe,
        redact_json_plan_for_policy,
    },
    t,
};
use serde_json::Value;

use super::{DocdbMetrics, YugabytePlanFacts, family};

pub(super) struct JsonCodec;

impl PlanCodec for JsonCodec {
    type Facts = YugabytePlanFacts;

    fn parse(&self, probe: &Probe<'_>, policy: &'static PlanPolicy) -> Result<ParsedPlan<Self::Facts>> {
        require_owner(policy)?;
        let value = probe.json().ok_or_else(|| Error::invalid(t!("plans.parse.data")))?.as_value();
        from_value(value, family::kind(value), family::statement(value), Some(probe.block))
    }

    fn redact_raw(&self, text: &str, policy: &'static PlanPolicy) -> Result<Option<String>> {
        require_owner(policy)?;
        Ok(redact_json_plan_for_policy(text, policy))
    }
}

fn require_owner(policy: &PlanPolicy) -> Result<()> {
    if policy.id() != crate::ID {
        return Err(Error::invalid(t!("engine.plans.source_engine_mismatch")));
    }
    Ok(())
}

pub fn from_value(
    value: &Value,
    kind: PlanKind,
    statement: Option<&str>,
    raw: Option<&str>,
) -> Result<ParsedPlan<YugabytePlanFacts>> {
    let mut plan = family::from_value(value, crate::ID, kind, statement, raw)?;
    let top = family::top(value);
    plan.facts.estimated_cost_unavailable = number(&top["Plan"], "Total Cost").is_none();
    let mut facts = YugabytePlanFacts { docdb: metrics(top, false), nodes: BTreeMap::new() };
    enrich(&mut plan.root, &top["Plan"], &mut facts.nodes);
    if kind == PlanKind::Generic {
        family::mark_generic(&mut plan);
    }
    let native = (facts.docdb.is_some() || !facts.nodes.is_empty()).then_some(facts);
    Ok(ParsedPlan { plan, native })
}

/// Native plan management samples hide their constants before export.
pub fn redacted_constants(plan: &mut PortablePlan) {
    fn mark(node: &mut PlanNode) {
        if node.predicate.is_some() || node.seek_predicate.is_some() {
            let reason = t!("provider.yugabyte.plan.redacted_constants");
            node.facts_mut().selectivity_guess = Some(reason.clone());
            node.props.insert(GUESSED_SELECTIVITY.into(), reason);
        }
        node.children.iter_mut().for_each(mark);
    }
    plan.facts.constants_redacted = true;
    mark(&mut plan.root);
}

fn number(v: &Value, key: &str) -> Option<f64> {
    v.get(key)?.as_f64().filter(|n| n.is_finite() && *n >= 0.0)
}
fn sum(v: &Value, keys: &[&str]) -> Option<f64> {
    keys.iter().filter_map(|key| number(v, key)).reduce(|a, b| a + b).filter(|n| n.is_finite())
}
fn metrics(v: &Value, node: bool) -> Option<DocdbMetrics> {
    let m = if node {
        DocdbMetrics {
            read_requests: sum(v, &["Storage Table Read Requests", "Storage Index Read Requests"]),
            write_requests: sum(v, &["Storage Table Write Requests", "Storage Index Write Requests"]),
            read_operations: sum(v, &["Storage Table Read Ops", "Storage Index Read Ops"]),
            rows_scanned: sum(v, &["Storage Table Rows Scanned", "Storage Index Rows Scanned"]),
            read_ms: sum(v, &["Storage Table Read Execution Time", "Storage Index Read Execution Time"]),
            write_ms: sum(v, &["Storage Table Write Execution Time", "Storage Index Write Execution Time"]),
            ..Default::default()
        }
    } else {
        DocdbMetrics {
            read_requests: number(v, "Storage Read Requests"),
            write_requests: number(v, "Storage Write Requests"),
            read_operations: number(v, "Storage Read Ops"),
            rows_scanned: number(v, "Storage Rows Scanned"),
            read_ms: number(v, "Storage Read Execution Time"),
            catalog_ms: number(v, "Catalog Read Execution Time"),
            ..Default::default()
        }
    };
    (m != DocdbMetrics::default()).then_some(m)
}

fn enrich(node: &mut PlanNode, v: &Value, nodes: &mut BTreeMap<u32, DocdbMetrics>) {
    node.facts_mut().estimated_rows_unavailable = number(v, "Plan Rows").is_none();
    if let Some(metrics) = metrics(v, true) {
        // DIST node counters are per-loop averages. The normalized PlanNode row fields are execution totals.
        if let Some(rows) = metrics.rows_scanned {
            node.rows_read = Some(rows * node.runs()).filter(|n| n.is_finite());
        }
        nodes.insert(node.id, metrics);
    }
    if let Some(filter) =
        ["Storage Filter", "Storage Index Filter"].iter().find_map(|k| v.get(k).and_then(Value::as_str))
    {
        node.predicate =
            Some(node.predicate.as_ref().map_or_else(|| filter.to_string(), |p| format!("({p}) AND ({filter})")));
        node.facts_mut().conditions.push(filter.into());
    }
    if let Some(guess) = family::parameter_guess(node) {
        node.facts_mut().selectivity_guess = Some(guess.clone());
        node.props.insert(GUESSED_SELECTIVITY.into(), guess);
    }
    // No heap row/page enrichment or PostgreSQL buffer measurements can describe DocDB reads.
    node.table_rows = None;
    let facts = node.facts_mut();
    facts.heap_fetches = None;
    facts.lossy_heap_blocks = None;
    facts.exact_heap_blocks = None;
    if let Some(runtime) = &mut node.runtime {
        runtime.logical_reads = None;
        runtime.physical_reads = None;
        runtime.spill_pages = None;
    }
    let children = v.get("Plans").and_then(Value::as_array).into_iter().flatten().filter(|v| v.is_object());
    for (child, v) in node.children.iter_mut().zip(children) {
        enrich(child, v, nodes);
    }
}
