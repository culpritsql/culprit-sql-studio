use super::json_members;
use culprit_model::plan::{MAX_PLAN_DEPTH, json_parse_message, too_deep};
use culprit_model::{Error, Result, message};
use serde_json::{Map, Value};

mod v1;
pub(super) mod value_depth;

/// Operations that wrap other operations, in the order MySQL nests them.
pub(super) const OPERATIONS: [&str; 7] = [
    "ordering_operation",
    "grouping_operation",
    "duplicates_removal",
    "windowing",
    "buffer_result",
    "nested_loop",
    "table",
];

/// Members only MariaDB writes; MySQL's version 1 JSON always has `cost_info` instead.
const MARIADB_KEYS: [&str; 9] = [
    "r_loops",
    "loops",
    "read_sorted_file",
    "filesort",
    "temporary_table",
    "query_optimization",
    "block-nl-join",
    "expression_cache",
    "subqueries",
];

/// Detect MariaDB in a programmatic JSON tree. Out-of-budget input supplies no format proof.
pub fn is_mariadb(value: &Value) -> bool {
    value_depth::require_programmatic_mariadb_bounds(value).is_ok() && has_mariadb_markers(value)
}

pub(super) fn detect_normalized(value: &Value) -> Result<bool> {
    value_depth::require_normalized_mariadb_depth(value)?;
    Ok(has_mariadb_markers(value))
}

fn has_mariadb_markers(value: &Value) -> bool {
    let mut maria = false;
    for map in value_depth::objects(value) {
        if map.contains_key("cost_info") || map.contains_key("rows_examined_per_scan") {
            return false;
        }
        maria |= MARIADB_KEYS.iter().any(|key| map.contains_key(*key))
            || (map.contains_key("rows") && map.contains_key("access_type"));
    }
    maria
}

#[cfg(feature = "plan-codecs")]
pub(super) fn too_large(len: usize) -> Error {
    Error::invalid(culprit_model::t!(
        "engine.plans.too_large",
        size = culprit_model::format::digits((len / (1024 * 1024)).to_string())
    ))
}

pub(super) fn first_plan(value: &Value) -> &Value {
    let document = first_document(value);
    document.get(QUERY_PLAN).unwrap_or(document)
}

/// Where MySQL 9.7 puts a plan of version 2. Older releases have its first operation beside the statement.
pub(super) const QUERY_PLAN: &str = "query_plan";

/// A plan with what the server says about its statement.
pub(super) fn first_document(value: &Value) -> &Value {
    value.as_array().and_then(|items| items.first()).unwrap_or(value)
}

pub(super) fn preflight_json(document: &str, positioned: bool, value: &Value) -> Result<()> {
    if first_plan(value).get("query_block").is_some() {
        let ordered = ordered_json(document, positioned)?;
        return v1::require_depth(first_plan(&ordered));
    }
    let mut pending = vec![(first_plan(value), 1)];
    while let Some((node, depth)) = pending.pop() {
        if depth > MAX_PLAN_DEPTH {
            return Err(too_deep());
        }
        if let Some(inputs) = node.get("inputs").and_then(Value::as_array) {
            pending.extend(inputs.iter().map(|input| (input, depth + 1)));
        }
    }
    Ok(())
}

/// Older MariaDB output repeats a table key. Preserve every occurrence when unwrapping native v1 documents.
pub(super) fn ordered_json(document: &str, positioned: bool) -> Result<Value> {
    let decode = |raw: &str, located: bool| {
        json_members::parse(raw).map_err(|error| {
            Error::invalid(message!(
                "plans.parse.invalid_json",
                reason = json_parse_message(&error, located.then_some(raw.as_bytes()))
            ))
        })
    };
    let mut value = decode(document, positioned)?;
    for _ in 0..3 {
        let outer = match &mut value {
            Value::Array(items) if items.len() == 1 => &mut items[0],
            other => other,
        };
        let Some(wrapper) = outer.as_object_mut().and_then(wrapper_value) else { break };
        value = match wrapper {
            Value::String(inner) => decode(&inner, false)?,
            other => other,
        };
    }
    Ok(value)
}

fn wrapper_value(object: &mut Map<String, Value>) -> Option<Value> {
    if object.len() != 1 {
        return None;
    }
    ["QUERY PLAN", "EXPLAIN", "explain"].into_iter().find_map(|key| object.remove(key))
}
