//! MySQL JSON v2 uses TREE operations with structured catalog names.
use culprit_model::plan::{PlanKind, PortablePlan};
use culprit_model::{Error, Result, t};
use serde_json::Value;

pub(super) fn decode(value: &Value, raw: &str, statement: Option<&str>, schema: Option<&str>) -> Result<PortablePlan> {
    // For an `UPDATE`, MySQL 9.7 only says "<not executable by iterator executor>" here.
    if value.get("access_type").is_none() {
        return Err(Error::invalid(t!("provider.mysql.plan.not_in_this_form")));
    }
    let mut rendered = String::new();
    tree(value, 0, &mut rendered);
    let mut plan = super::tree::parse(&rendered, statement, schema)?;
    if !has_actuals(value) {
        plan.kind = PlanKind::Estimated;
    }
    super::tree::apply_v2_names(value, &mut plan.root);
    plan.raw = Some(raw.into());
    Ok(plan)
}

fn has_actuals(value: &Value) -> bool {
    match value {
        Value::Object(object) => object.contains_key("actual_rows") || object.values().any(has_actuals),
        Value::Array(values) => values.iter().any(has_actuals),
        _ => false,
    }
}

/// Render a version 2 node as an EXPLAIN tree line, then its inputs four spaces deeper.
fn tree(node: &Value, depth: usize, out: &mut String) {
    let op = node.get("operation").and_then(Value::as_str).unwrap_or("Operation");
    out.push_str(&"    ".repeat(depth));
    out.push_str("-> ");
    out.push_str(op.lines().next().unwrap_or(op));
    let num = |k: &str| node.get(k).and_then(Value::as_f64);
    let mut stats = Vec::new();
    if let Some(cost) = num("estimated_total_cost") {
        stats.push(format!("cost={cost}"));
    }
    if let Some(rows) = num("estimated_rows") {
        stats.push(format!("rows={rows}"));
    }
    if !stats.is_empty() {
        out.push_str(&format!("  ({})", stats.join(" ")));
    }
    if let Some(rows) = num("actual_rows") {
        let first = num("actual_first_row_ms").unwrap_or(0.0);
        let last = num("actual_last_row_ms").unwrap_or(first);
        let loops = num("actual_loops").unwrap_or(1.0);
        out.push_str(&format!(" (actual time={first}..{last} rows={rows} loops={loops})"));
    }
    out.push('\n');
    for input in node.get("inputs").and_then(Value::as_array).into_iter().flatten() {
        tree(input, depth + 1, out);
    }
}
