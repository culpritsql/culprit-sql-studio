use culprit_model::Result;
use culprit_model::plan::{
    MAX_PLAN_BYTES, NodeKind, ParsedPlan, PlanFacts, PlanKind, PlanNode, PortablePlan, digest, json_parse_message,
};
use serde_json::Value;

use super::{
    CLICKHOUSE_MAX_PLAN_NODES as MAX_NODES, ClickHouseOperatorShape, ClickHousePlanFacts, recorded,
    shape::{invalid, recognized},
};

fn read_json(raw: &str, positioned: bool) -> Result<Value> {
    serde_json::from_str(raw)
        .map_err(|error| invalid().with_hint(json_parse_message(&error, positioned.then_some(raw.as_bytes()))))
}

pub fn parse(raw: &str) -> Result<ParsedPlan<ClickHousePlanFacts>> {
    if raw.len() > MAX_PLAN_BYTES {
        return Err(invalid());
    }
    decode(raw, &read_json(raw, true)?)
}

pub(super) fn decode(raw: &str, value: &Value) -> Result<ParsedPlan<ClickHousePlanFacts>> {
    if recorded::recognized(value) {
        return recorded_plan(raw, value);
    }
    if !recognized(value) || value.as_array().is_none_or(|plans| plans.len() != 1) {
        return Err(invalid());
    }
    let root = node(&value[0]["Plan"], 0, &mut 0)?;
    Ok(ParsedPlan { plan: portable(raw, PlanKind::Estimated, root), native: None })
}

/// A terminal log row can carry an empty document or the server's plan-serialization error.
/// Neither supplies a plan. Future document versions are left for a reader that knows their contract.
pub fn parse_recorded(raw: &str) -> Result<Option<ParsedPlan<ClickHousePlanFacts>>> {
    if raw.len() > MAX_PLAN_BYTES {
        return Err(invalid());
    }
    let value = read_json(raw, true)?;
    let document = value.as_object().ok_or_else(invalid)?;
    if document.is_empty() || document.len() == 1 && value["Error"].is_string() {
        return Ok(None);
    }
    if recorded::version(&value).ok_or_else(invalid)? != 1 {
        return Ok(None);
    }
    recorded_plan(raw, &value).map(Some)
}

fn recorded_plan(raw: &str, value: &Value) -> Result<ParsedPlan<ClickHousePlanFacts>> {
    let (kind, root) = recorded::parse(value)?;
    let native = operator_shape(&root).map(|shape| ClickHousePlanFacts { operator_shape: Some(shape) });
    Ok(ParsedPlan { plan: portable(raw, kind, root), native })
}

fn portable(raw: &str, kind: PlanKind, root: PlanNode) -> PortablePlan {
    PortablePlan {
        engine: crate::ID,
        kind,
        statement: None,
        total_cost: 0.0,
        root,
        warnings: vec![],
        index_hints: vec![],
        props: Default::default(),
        facts: PlanFacts { estimated_cost_unavailable: true, ..Default::default() },
        raw: Some(raw.into()),
        insights: None,
        view: None,
    }
}
fn node(value: &Value, depth: usize, count: &mut u32) -> Result<PlanNode> {
    if depth >= culprit_model::plan::MAX_PLAN_DEPTH || *count >= MAX_NODES {
        return Err(culprit_model::plan::too_deep());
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

pub(super) fn operator(op: &str, id: u32, children: Vec<PlanNode>) -> PlanNode {
    let kind = match op {
        "Aggregating" | "MergingAggregated" => NodeKind::Aggregate,
        "Sorting" | "MergeSorting" => NodeKind::Sort,
        "Join" | "FilledJoin" => NodeKind::Join,
        "Filter" | "Expression" => NodeKind::Compute,
        s if s.starts_with("ReadFrom") => NodeKind::Scan,
        _ => NodeKind::Other,
    };
    let mut node = PlanNode {
        names: Default::default(),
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
    };
    node.set_stated_rows(None);
    node
}

/// Each native index step has its own input and output population in the current estimated plan.
fn pruning_steps(node: &Value) -> culprit_model::Properties {
    let mut properties = culprit_model::Properties::new();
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

/// Native node type and child order describe structure. Per-run IDs and statistics do not.
fn operator_shape(root: &PlanNode) -> Option<ClickHouseOperatorShape> {
    let (mut steps, mut joins, mut sorts, mut aggregates) = (0, 0, 0, 0);
    let mut encoded = Vec::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if steps >= MAX_NODES || node.op.is_empty() {
            return None;
        }
        steps += 1;
        match node.kind {
            NodeKind::Join => joins += 1,
            NodeKind::Sort => sorts += 1,
            NodeKind::Aggregate => aggregates += 1,
            _ => {}
        }
        encoded.extend_from_slice(&u32::try_from(node.op.len()).ok()?.to_be_bytes());
        encoded.extend_from_slice(node.op.as_bytes());
        encoded.extend_from_slice(&u32::try_from(node.children.len()).ok()?.to_be_bytes());
        pending.extend(node.children.iter().rev());
    }
    let fingerprint = culprit_model::Digest::try_from(digest(&encoded)).ok()?;
    Some(ClickHouseOperatorShape { fingerprint, steps, joins, sorts, aggregates })
}

#[cfg(test)]
mod reader_diagnostics {
    use super::*;

    #[test]
    fn estimated_and_recorded_json_report_only_the_safe_parse_position() {
        let document = "{\n  \"private-plan-sample\":}";
        for error in [parse(document).err().unwrap(), parse_recorded(document).err().unwrap()] {
            assert_eq!(error.code, culprit_model::ErrorCode::InvalidInput);
            assert_eq!(error.hint.as_deref(), Some("invalid syntax at line 2, column 25"));
            assert!(!serde_json::to_string(&error).unwrap().contains("private-plan-sample"));
        }
    }
    #[test]
    fn clickhouse_json_diagnostics_count_characters_after_a_multibyte_key() {
        let document = r#"{"é":}"#;
        for error in [parse(document).err().unwrap(), parse_recorded(document).err().unwrap()] {
            assert_eq!(error.hint.as_deref(), Some("invalid syntax at line 1, column 6"));
        }
    }
}
