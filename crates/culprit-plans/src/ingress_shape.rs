//! Operator topology at the input boundary, without opening a codec or resolving an owner.
use culprit_core::{EngineRefusal, MAX_OWNER_DEPTH, MAX_PLAN_DEPTH, ResolveResult, Result, plan::too_deep};
use serde_json::Value;

pub(crate) fn require_portable_tree_depth<'a, T: 'a>(
    root: &'a T,
    children: impl Fn(&'a T) -> &'a [T],
) -> ResolveResult<()> {
    if exceeds_depth(root, children, usize::from(MAX_OWNER_DEPTH)) {
        return Err(EngineRefusal::DepthLimit);
    }
    Ok(())
}

/// Count actual operator edges. JSON's container limit also counts wrappers and unrelated properties.
pub(crate) fn require_json_tree_depth(root: &Value, child_member: &str) -> Result<()> {
    require_tree_depth(root, |node| node.get(child_member).and_then(Value::as_array).map_or(&[], Vec::as_slice))
}

pub(crate) fn require_tree_depth<'a, T: 'a>(root: &'a T, children: impl Fn(&'a T) -> &'a [T]) -> Result<()> {
    if exceeds_depth(root, children, MAX_PLAN_DEPTH) {
        return Err(too_deep());
    }
    Ok(())
}

fn exceeds_depth<'a, T: 'a>(root: &'a T, children: impl Fn(&'a T) -> &'a [T], max_depth: usize) -> bool {
    let mut ancestors = vec![std::slice::from_ref(root).iter()];
    while let Some(siblings) = ancestors.last_mut() {
        if let Some(operator) = siblings.next() {
            if ancestors.len() > max_depth {
                return true;
            }
            ancestors.push(children(operator).iter());
        } else {
            ancestors.pop();
        }
    }
    false
}
