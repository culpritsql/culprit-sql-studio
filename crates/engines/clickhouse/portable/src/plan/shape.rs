use culprit_model::{Error, Result, message};
use serde_json::Value;

use super::recorded;

pub(super) fn invalid() -> Error {
    Error::invalid(message!("provider.clickhouse.plan"))
}

pub(super) fn recognized(value: &Value) -> bool {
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
pub(super) fn require_operator_depth(value: &Value) -> Result<()> {
    if recorded::recognized(value) {
        recorded::require_operator_depth(value)
    } else if let Some(root) = value.pointer("/0/Plan") {
        require_json_tree_depth(root)
    } else {
        Ok(())
    }
}

// Both the depth and the allocation needed by the decoded operator tree are bounded at detection.
fn require_json_tree_depth(root: &Value) -> Result<()> {
    let mut pending = vec![(root, 1)];
    let mut count = 0;
    while let Some((node, depth)) = pending.pop() {
        count += 1;
        if count > super::CLICKHOUSE_MAX_PLAN_NODES || depth > culprit_model::plan::MAX_PLAN_DEPTH {
            return Err(culprit_model::plan::too_deep());
        }
        if let Some(children) = node.get("Plans") {
            let children = children.as_array().ok_or_else(invalid)?;
            if children.len() > super::CLICKHOUSE_MAX_PLAN_NODES as usize - count as usize - pending.len() {
                return Err(culprit_model::plan::too_deep());
            }
            pending.extend(children.iter().map(|child| (child, depth + 1)));
        }
    }
    Ok(())
}
