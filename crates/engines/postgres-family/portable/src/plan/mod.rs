//! JSON EXPLAIN structure shared by PostgreSQL and YSQL. The caller supplies the owner.

use culprit_model::{
    Result,
    plan::{MAX_PLAN_DEPTH, too_deep},
};
use serde_json::{Map, Value};

#[cfg(feature = "plan-codecs")]
mod json;
#[cfg(feature = "plan-codecs")]
mod parameters;
pub mod portable_facts;
pub mod redaction;

#[cfg(feature = "plan-codecs")]
pub use json::from_value;
#[cfg(feature = "plan-codecs")]
pub use parameters::{guessed_selectivity, mark_generic, parameter_guess};

pub const JSON_FAMILY: &str = "postgres-explain-json";

pub fn top(value: &Value) -> &Value {
    value.as_array().and_then(|items| items.first()).unwrap_or(value)
}

pub fn is_explain(value: &Value) -> bool {
    top(value).get("Plan").is_some()
}

/// Marker presence decides the native format even if the corresponding measurement is unusable.
pub fn has_ysql_markers(value: &Value) -> bool {
    contains_any_key(
        value,
        &["Storage Read Requests", "Storage Table Read Requests", "Storage Filter", "Storage Index Filter"],
    )
}

#[cfg(feature = "plan-codecs")]
pub fn statement(value: &Value) -> Option<&str> {
    let top = top(value);
    ["Query Text", "query"].iter().find_map(|key| top.get(*key).and_then(Value::as_str))
}

#[cfg(feature = "plan-codecs")]
pub fn kind(value: &Value) -> culprit_model::plan::PlanKind {
    use culprit_model::plan::PlanKind;
    if contains_any_key(value, &["Actual Loops"]) { PlanKind::Actual } else { PlanKind::Estimated }
}

fn contains_any_key(value: &Value, keys: &[&str]) -> bool {
    values(value).any(|(value, _)| value.as_object().is_some_and(|map| keys.iter().any(|key| map.contains_key(*key))))
}

pub fn require_json_depth(value: &Value) -> Result<()> {
    let Some(root) = top(value).get("Plan") else { return Ok(()) };
    let mut ancestors = vec![std::slice::from_ref(root).iter()];
    while let Some(siblings) = ancestors.last_mut() {
        if let Some(operator) = siblings.next() {
            if ancestors.len() > MAX_PLAN_DEPTH {
                return Err(too_deep());
            }
            let children = operator.get("Plans").and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
            ancestors.push(children.iter());
        } else {
            ancestors.pop();
        }
    }
    Ok(())
}

#[cfg(feature = "plan-codecs")]
fn require_decoded_value_depth(value: &Value) -> Result<()> {
    // Programmatic inputs have not passed serde_json's default container limit.
    const MAX_JSON_CONTAINERS: usize = 127;
    if values(value).any(|(_, depth)| depth > MAX_JSON_CONTAINERS) {
        return Err(culprit_model::Error::invalid(culprit_model::message!("plans.parse.data")));
    }
    Ok(())
}

fn values(root: &Value) -> impl Iterator<Item = (&Value, usize)> {
    fn children(value: &Value) -> impl Iterator<Item = &Value> {
        value.as_object().into_iter().flat_map(Map::values).chain(value.as_array().into_iter().flatten())
    }
    let mut ancestors = vec![children(root)];
    let mut root = Some(root);
    std::iter::from_fn(move || {
        if let Some(value) = root.take() {
            return Some((value, usize::from(value.is_object() || value.is_array())));
        }
        loop {
            match ancestors.last_mut()?.next() {
                Some(child) => {
                    if child.is_object() || child.is_array() {
                        ancestors.push(children(child));
                    }
                    return Some((child, ancestors.len()));
                }
                None => {
                    ancestors.pop();
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn preflight_counts_only_operator_edges() {
        let leaf = json!({"Node Type":"Seq Scan","Details":[[["not an operator"]]]});
        let mut tree = leaf.clone();
        for _ in 1..MAX_PLAN_DEPTH {
            tree = json!({"Plans":[tree]});
        }
        assert!(require_json_depth(&json!([{"Plan":tree.clone()}])).is_ok());
        assert!(require_json_depth(&json!({"Plan":{"Plans":[tree]}})).is_err());
    }
}
