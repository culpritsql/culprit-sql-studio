//! ClickHouse exposes an estimated EXPLAIN tree and a versioned graph recorded for a single execution.
mod recorded;
use culprit_core::{Engine, Error, NodeKind, Plan, PlanKind, PlanNode, Result, message};
use serde_json::Value;

const MAX_NODES: u32 = 4096;

fn invalid() -> Error {
    Error::invalid(message!("provider.clickhouse.plan"))
}

pub(crate) fn recognized(value: &Value) -> bool {
    if recorded::recognized(value) {
        return true;
    }
    let Some(root) = value.pointer("/0/Plan") else {
        return false;
    };
    root.get("Node Id").is_some()
        || root
            .get("Node Type")
            .and_then(Value::as_str)
            .is_some_and(|op| op.starts_with("ReadFrom") || matches!(op, "Expression" | "Aggregating" | "Sorting"))
}
pub fn parse(raw: &str) -> Result<Plan> {
    if raw.len() > crate::MAX_PLAN_BYTES {
        return Err(invalid());
    }
    let value: Value = serde_json::from_str(raw).map_err(|_| invalid())?;
    let (kind, root) = if recorded::recognized(&value) {
        recorded::parse(&value)?
    } else {
        if !recognized(&value) || value.as_array().is_none_or(|plans| plans.len() != 1) {
            return Err(invalid());
        }
        (PlanKind::Estimated, node(&value[0]["Plan"], 0, &mut 0)?)
    };
    Ok(plan(raw, kind, root))
}

/// A terminal log row can carry an empty document or the server's plan-serialization error.
/// Neither supplies a plan. Future document versions are left for a reader that knows their contract.
pub fn parse_recorded(raw: &str) -> Result<Option<Plan>> {
    if raw.len() > crate::MAX_PLAN_BYTES {
        return Err(invalid());
    }
    let value: Value = serde_json::from_str(raw).map_err(|_| invalid())?;
    let document = value.as_object().ok_or_else(invalid)?;
    if document.is_empty() || document.len() == 1 && value["Error"].is_string() {
        return Ok(None);
    }
    if recorded::version(&value).ok_or_else(invalid)? != 1 {
        return Ok(None);
    }
    let (kind, root) = recorded::parse(&value)?;
    Ok(Some(plan(raw, kind, root)))
}

fn plan(raw: &str, kind: PlanKind, root: PlanNode) -> Plan {
    Plan {
        engine: Engine::Clickhouse,
        kind,
        statement: None,
        total_cost: 0.0,
        root,
        warnings: vec![],
        index_hints: vec![],
        props: Default::default(),
        facts: culprit_core::PlanFacts { estimated_cost_unavailable: true, ..Default::default() },
        raw: Some(raw.into()),
        insights: None,
        view: None,
    }
}
fn node(value: &Value, depth: usize, count: &mut u32) -> Result<PlanNode> {
    if depth >= culprit_core::MAX_PLAN_DEPTH || *count >= MAX_NODES {
        return Err(culprit_core::plan::too_deep());
    }
    let op = value.get("Node Type").and_then(Value::as_str).filter(|v| !v.is_empty()).ok_or_else(invalid)?;
    *count += 1;
    let id = *count;
    let children = match value.get("Plans") {
        None => vec![],
        Some(rows) => {
            rows.as_array().ok_or_else(invalid)?.iter().map(|row| node(row, depth + 1, count)).collect::<Result<_>>()?
        }
    };
    let mut node = operator(op, id, children);
    node.props = pruning_steps(value);
    node.detail = value.get("Description").and_then(Value::as_str).map(str::to_owned);
    Ok(node)
}

fn operator(op: &str, id: u32, children: Vec<PlanNode>) -> PlanNode {
    let kind = match op {
        "Aggregating" | "MergingAggregated" => NodeKind::Aggregate,
        "Sorting" | "MergeSorting" => NodeKind::Sort,
        "Join" | "FilledJoin" => NodeKind::Join,
        "Filter" | "Expression" => NodeKind::Compute,
        s if s.starts_with("ReadFrom") => NodeKind::Scan,
        _ => NodeKind::Other,
    };
    PlanNode {
        id,
        op: op.into(),
        kind,
        detail: None,
        object: None,
        index: None,
        seek_predicate: None,
        predicate: None,
        est_rows: 0.0,
        est_executions: 1.0,
        act_rows: None,
        act_executions: None,
        rows_read: None,
        table_rows: None,
        subtree_cost: 0.0,
        self_cost: 0.0,
        act_time_ms: None,
        runtime: None,
        warnings: vec![],
        props: Default::default(),
        facts: Default::default(),
        children,
    }
}

/// Each native index step has its own input and output population in the current estimated plan.
fn pruning_steps(node: &Value) -> culprit_core::Properties {
    let mut properties = culprit_core::Properties::new();
    let Some(steps) = node.get("Indexes").and_then(Value::as_array) else { return properties };
    for (ordinal, step) in steps.iter().enumerate() {
        let Some(kind) = step.get("Type").and_then(Value::as_str) else { continue };
        for (label, before, after) in
            [("Parts", "Initial Parts", "Selected Parts"), ("Granules", "Initial Granules", "Selected Granules")]
        {
            if let (Some(initial), Some(selected)) = (step[before].as_u64(), step[after].as_u64())
                && selected <= initial
            {
                properties.insert(format!("{} · {} · {}", ordinal + 1, kind, label), format!("{selected} / {initial}"));
            }
        }
    }
    properties
}
