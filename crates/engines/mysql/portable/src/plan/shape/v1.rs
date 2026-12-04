//! Operator edges of the native v1 plans. JSON containers are a separate bound: some wrappers
//! are transparent and a nested loop can add one operator around several tables.

use culprit_model::Result;
use culprit_model::plan::{MAX_PLAN_DEPTH, too_deep};
use serde_json::{Map, Value};

use super::{OPERATIONS, detect_normalized};

#[derive(Clone, Copy, Default)]
struct Siblings {
    count: u8,
    depth: usize,
}

impl Siblings {
    fn and(self, other: Self) -> Self {
        Self { count: (self.count + other.count).min(2), depth: self.depth.max(other.depth) }
    }

    fn parent(self) -> Self {
        Self { count: 1, depth: self.depth + 1 }
    }
}

fn siblings<T>(items: impl IntoIterator<Item = T>, shape: impl FnMut(T) -> Siblings) -> Siblings {
    items.into_iter().map(shape).fold(Siblings::default(), Siblings::and)
}

fn list<'a>(map: &'a Map<String, Value>, key: &str) -> impl Iterator<Item = &'a Value> {
    map.get(key).and_then(Value::as_array).into_iter().flatten()
}

pub(super) fn require_depth(value: &Value) -> Result<()> {
    let Some(block) = value.get("query_block").and_then(Value::as_object) else { return Ok(()) };
    let shape = if detect_normalized(value)? { maria_block(block) } else { mysql_block(block) };
    if shape.depth > MAX_PLAN_DEPTH { Err(too_deep()) } else { Ok(()) }
}

fn block_in(value: &Value) -> Option<&Map<String, Value>> {
    value.get("query_block").and_then(Value::as_object)
}

fn union(map: &Map<String, Value>, block: fn(&Map<String, Value>) -> Siblings) -> Siblings {
    map.get("union_result").and_then(Value::as_object).map_or_else(Siblings::default, |map| {
        siblings(list(map, "query_specifications").filter_map(block_in), block).parent()
    })
}

fn mysql_block(map: &Map<String, Value>) -> Siblings {
    mysql_operations(map)
        .and(union(map, mysql_block))
        .and(siblings(list(map, "select_list_subqueries").filter_map(block_in), mysql_block))
        .parent()
}

fn mysql_operations(map: &Map<String, Value>) -> Siblings {
    siblings(OPERATIONS.into_iter().filter_map(|key| Some((key, map.get(key)?))), |(key, value)| {
        if key == "nested_loop" {
            return siblings(value.as_array().into_iter().flatten().filter_map(Value::as_object), mysql_operations)
                .parent();
        }
        let Some(map) = value.as_object() else { return Siblings::default() };
        if key == "table" {
            siblings(map.get("materialized_from_subquery").and_then(block_in), mysql_block)
                .and(siblings(list(map, "attached_subqueries").filter_map(block_in), mysql_block))
                .parent()
        } else {
            mysql_operations(map).parent()
        }
    })
}

fn maria_block(map: &Map<String, Value>) -> Siblings {
    maria_operations(map)
        .and(union(map, maria_block))
        .and(siblings(
            list(map, "subqueries").filter_map(|sub| match sub.get("query_block") {
                Some(block) => block.as_object(),
                None => sub.get("expression_cache").or_else(|| sub.get("subquery_cache")).and_then(block_in),
            }),
            maria_block,
        ))
        .parent()
}

fn maria_operations(map: &Map<String, Value>) -> Siblings {
    siblings(map, |(key, value)| match (key.as_str(), value.as_object()) {
        ("table", Some(table)) => maria_table(table),
        ("read_sorted_file", Some(map)) => maria_operations(map),
        ("filesort" | "temporary_table" | "duplicates_removal" | "window_functions_computation", Some(map)) => {
            maria_operations(map).parent()
        }
        ("nested_loop", None) => {
            let inputs = siblings(value.as_array().into_iter().flatten().filter_map(Value::as_object), |item| {
                let table = item.get("table").and_then(Value::as_object);
                let buffer = item.get("block-nl-join").and_then(Value::as_object);
                match (table, buffer) {
                    (Some(table), _) => maria_table(table),
                    (None, Some(buffer)) => siblings(buffer.get("table").and_then(Value::as_object), maria_table),
                    (None, None) => maria_operations(item),
                }
            });
            if inputs.count > 1 { inputs.parent() } else { inputs }
        }
        ("duplicates_removal", None) => {
            siblings(value.as_array().into_iter().flatten().filter_map(Value::as_object), maria_operations).parent()
        }
        _ => Siblings::default(),
    })
}

fn maria_table(table: &Map<String, Value>) -> Siblings {
    siblings(table.get("materialized").and_then(block_in), maria_block).parent()
}
