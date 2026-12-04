//! Postgres's text EXPLAIN, rebuilt as the JSON EXPLAIN produces so one reader handles both.

use culprit_core::{Error, Result};
use serde_json::{Map, Value, json};

struct Frame {
    /// Column where this node's header (or the marker text) starts; its details sit to the right of it.
    col: usize,
    /// Operator depth at this frame. A subplan label inherits its parent's depth.
    operator_depth: usize,
    node: Option<Map<String, Value>>,
    marker: Option<String>,
    children: Vec<Value>,
}

pub(crate) fn to_json(text: &str) -> Result<Value> {
    to_json_inner(text, true)
}

pub(crate) fn require_operator_depth(text: &str) -> Result<()> {
    to_json_inner(text, false).map(drop)
}

fn to_json_inner(text: &str, include_facts: bool) -> Result<Value> {
    let read_header = |header| if include_facts { node_header(header) } else { Map::new() };
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let base = lines.first().map(|l| indent(l)).unwrap_or(0);
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Value> = None;
    let mut top = Map::new();
    let mut section: Option<String> = None;

    for (n, line) in lines.iter().enumerate() {
        let col = indent(line).saturating_sub(base);
        let body = line.trim();
        if n == 0 {
            let header = body.strip_prefix("->").map(str::trim_start).unwrap_or(body);
            stack.push(Frame {
                col,
                operator_depth: 1,
                node: Some(read_header(header)),
                marker: None,
                children: Vec::new(),
            });
            continue;
        }
        if root.is_some() || col == 0 {
            // After the tree: "Planning Time: 0.2 ms", "Execution Time", "Planning:" / "JIT:" blocks.
            close(&mut stack, &mut root, |_| false);
            if !include_facts {
                continue;
            }
            let (key, value) = body.split_once(':').map(|(k, v)| (k.trim(), v.trim())).unwrap_or((body, ""));
            if col == 0 {
                section = value.is_empty().then(|| key.to_string());
                if !value.is_empty() {
                    top.insert(key.to_string(), scalar(key, value));
                }
            } else if let Some(section) = &section {
                top.insert(format!("{section} {key}"), scalar(key, value));
            }
            continue;
        }
        close(&mut stack, &mut root, |f| f.col < col);
        let parent_depth = stack.last().map_or(0, |f| f.operator_depth);
        if let Some(rest) = body.strip_prefix("->") {
            if parent_depth >= culprit_core::MAX_PLAN_DEPTH {
                return Err(culprit_core::plan::too_deep());
            }
            let header = rest.trim_start();
            let mut node = read_header(header);
            if include_facts && let Some(name) = stack.last().and_then(|f| f.marker.clone()) {
                let relationship = name.split_whitespace().next().unwrap_or("SubPlan").to_string();
                node.insert("Parent Relationship".into(), Value::String(relationship));
                node.insert("Subplan Name".into(), Value::String(name));
            }
            let header_col = col + (body.len() - header.len());
            stack.push(Frame {
                col: header_col,
                operator_depth: parent_depth + 1,
                node: Some(node),
                marker: None,
                children: Vec::new(),
            });
            continue;
        }
        if is_marker(body) {
            stack.push(Frame {
                col,
                operator_depth: parent_depth,
                node: None,
                marker: include_facts.then(|| body.to_string()),
                children: Vec::new(),
            });
            continue;
        }
        if include_facts && let Some(node) = stack.iter_mut().rev().find_map(|f| f.node.as_mut()) {
            details(node, body);
        }
    }
    close(&mut stack, &mut root, |_| false);
    let plan = root.ok_or_else(|| Error::invalid(culprit_core::t!("engine.plans.no_nodes")))?;
    let mut out = Map::new();
    out.insert("Plan".into(), plan);
    out.extend(top);
    Ok(Value::Array(vec![Value::Object(out)]))
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn is_marker(body: &str) -> bool {
    let first = body.split_whitespace().next().unwrap_or("");
    matches!(first, "InitPlan" | "SubPlan" | "CTE") && !body.contains(": ")
}

/// Pop finished frames, attaching each node to the node below it (markers only label the next child).
fn close(stack: &mut Vec<Frame>, root: &mut Option<Value>, keep: impl Fn(&Frame) -> bool) {
    while let Some(frame) = stack.last() {
        if keep(frame) {
            break;
        }
        let frame = stack.pop().expect("checked above");
        let Some(mut node) = frame.node else { continue };
        if !frame.children.is_empty() {
            node.insert("Plans".into(), Value::Array(frame.children));
        }
        match stack.iter_mut().rev().find(|f| f.node.is_some()) {
            Some(parent) => parent.children.push(Value::Object(node)),
            None => *root = Some(Value::Object(node)),
        }
    }
}

/// `Index Scan Backward using ix on public.orders o  (cost=0.43..8.45 rows=1 width=8) (actual time=… rows=1 loops=1)`.
fn node_header(header: &str) -> Map<String, Value> {
    let mut map = Map::new();
    let cut = unquoted_position(header, |rest| {
        ["(cost=", "(actual ", "(never executed)"].iter().any(|marker| rest.starts_with(marker))
    })
    .unwrap_or(header.len());
    let (name, stats) = header.split_at(cut);
    if let Some(cost) = group(stats, "(cost=") {
        let mut parts = cost.split_whitespace();
        if let Some((startup, total)) = parts.next().and_then(|r| r.split_once("..")) {
            insert_num(&mut map, "Startup Cost", startup);
            insert_num(&mut map, "Total Cost", total);
        }
        for part in parts {
            match part.split_once('=') {
                Some(("rows", v)) => insert_num(&mut map, "Plan Rows", v),
                Some(("width", v)) => insert_num(&mut map, "Plan Width", v),
                _ => {}
            }
        }
    }
    if let Some(actual) = group(stats, "(actual ") {
        for part in actual.split_whitespace() {
            match part.split_once('=') {
                Some(("time", v)) => {
                    if let Some((a, b)) = v.split_once("..") {
                        insert_num(&mut map, "Actual Startup Time", a);
                        insert_num(&mut map, "Actual Total Time", b);
                    }
                }
                Some(("rows", v)) => insert_num(&mut map, "Actual Rows", v),
                Some(("loops", v)) => insert_num(&mut map, "Actual Loops", v),
                _ => {}
            }
        }
    } else if stats.contains("(never executed)") {
        map.insert("Actual Rows".into(), json!(0));
        map.insert("Actual Loops".into(), json!(0));
        map.insert("Actual Total Time".into(), json!(0));
    }
    node_name(name.trim(), &mut map);
    map
}

fn group<'a>(stats: &'a str, open: &str) -> Option<&'a str> {
    let start = stats.find(open)? + open.len();
    let end = stats[start..].find(')')? + start;
    Some(&stats[start..end])
}

fn node_name(name: &str, map: &mut Map<String, Value>) {
    let mut name = name.to_string();
    if let Some(rest) = name.strip_prefix("Parallel ") {
        map.insert("Parallel Aware".into(), json!(true));
        name = rest.to_string();
    }
    if let Some(rest) = name.strip_prefix("Async ") {
        map.insert("Async Capable".into(), json!(true));
        name = rest.to_string();
    }
    for (prefix, mode) in [("Partial ", "Partial"), ("Finalize ", "Finalize")] {
        if let Some(rest) = name.strip_prefix(prefix) {
            map.insert("Partial Mode".into(), json!(mode));
            name = rest.to_string();
        }
    }
    for op in ["Insert", "Update", "Delete", "Merge"] {
        if let Some(target) = name.strip_prefix(&format!("{op} on ")) {
            map.insert("Node Type".into(), json!("ModifyTable"));
            map.insert("Operation".into(), json!(op));
            relation(target, map);
            return;
        }
    }
    let (head, index, target) = match split_unquoted(&name, " using ") {
        Some((head, rest)) => match split_unquoted(rest, " on ") {
            Some((index, target)) => (head.to_string(), Some(index.to_string()), Some(target.to_string())),
            None => (head.to_string(), Some(rest.to_string()), None),
        },
        None => match split_unquoted(&name, " on ") {
            Some((head, target)) => (head.to_string(), None, Some(target.to_string())),
            None => (name.clone(), None, None),
        },
    };
    let mut node_type = head.clone();
    if let Some(scan) = head.strip_suffix(" Backward") {
        node_type = scan.to_string();
        map.insert("Scan Direction".into(), json!("Backward"));
    }
    if let Some(index) = index.as_deref().map(str::trim).filter(|name| valid_component(name)) {
        map.insert("Index Name".into(), json!(unquote(index)));
    }
    if node_type.starts_with("Custom Scan") {
        node_type = "Custom Scan".into();
    }
    // "Hash Left Join" → Hash Join + Left; "Nested Loop Anti Join" → Nested Loop + Anti.
    for join in ["Nested Loop", "Hash", "Merge"] {
        if let Some(rest) = node_type.strip_prefix(join).map(str::trim)
            && (rest == "Join" || rest.ends_with(" Join") || (join == "Nested Loop" && rest.is_empty()))
        {
            let kind =
                rest.strip_suffix("Join").map(str::trim).filter(|k| !k.is_empty()).unwrap_or("Inner").to_string();
            map.insert("Join Type".into(), json!(kind));
            node_type = if join == "Nested Loop" { join.to_string() } else { format!("{join} Join") };
            break;
        }
    }
    let aggregate = match node_type.as_str() {
        "Aggregate" => Some("Plain"),
        "HashAggregate" => Some("Hashed"),
        "GroupAggregate" => Some("Sorted"),
        "MixedAggregate" => Some("Mixed"),
        _ => None,
    };
    if let Some(strategy) = aggregate {
        node_type = "Aggregate".into();
        map.insert("Strategy".into(), json!(strategy));
    }
    for (prefix, strategy) in [("HashSetOp ", "Hashed"), ("SetOp ", "Sorted")] {
        if let Some(command) = node_type.strip_prefix(prefix).map(str::to_string) {
            node_type = "SetOp".into();
            map.insert("Strategy".into(), json!(strategy));
            map.insert("Command".into(), json!(command));
        }
    }
    if let Some(target) = target {
        match node_type.as_str() {
            "Bitmap Index Scan" => {
                let index = target.trim();
                if valid_component(index) {
                    map.insert("Index Name".into(), json!(unquote(index)));
                }
            }
            "Function Scan" | "Table Function Scan" => {
                let (name, alias) = tokens(&target);
                map.insert("Function Name".into(), json!(name));
                if let Some(alias) = alias {
                    map.insert("Alias".into(), json!(alias));
                }
            }
            "CTE Scan" | "WorkTable Scan" => {
                let (name, alias) = tokens(&target);
                map.insert("CTE Name".into(), json!(name));
                map.insert("Alias".into(), json!(alias.unwrap_or(name)));
            }
            "Subquery Scan" | "Values Scan" | "Named Tuplestore Scan" => {
                map.insert("Alias".into(), json!(tokens(&target).0));
            }
            _ => relation(&target, map),
        }
    }
    map.insert("Node Type".into(), json!(node_type));
}

/// `public.orders o` → Schema, Relation Name, Alias. Decode each quote-delimited component only after splitting.
fn relation(target: &str, map: &mut Map<String, Value>) {
    let (qualified, alias) = raw_tokens(target);
    let Some((schema, table)) = relation_parts(qualified) else { return };
    if let Some(schema) = schema {
        map.insert("Schema".into(), json!(schema));
    }
    map.insert(
        "Alias".into(),
        json!(alias.filter(|name| valid_component(name)).map_or_else(|| table.clone(), unquote)),
    );
    map.insert("Relation Name".into(), json!(table));
}

fn relation_parts(name: &str) -> Option<(Option<String>, String)> {
    let (schema, table) = match split_unquoted(name, ".") {
        Some((schema, table)) => {
            if split_unquoted(table, ".").is_some() || !valid_component(schema) {
                return None;
            }
            (Some(unquote(schema)), table)
        }
        None => (None, name),
    };
    valid_component(table).then(|| (schema, unquote(table)))
}

fn valid_component(token: &str) -> bool {
    if token.starts_with('"') {
        culprit_core::sql::quoted_end(token.as_bytes(), 0, b'"', false).ok() == Some(token.len())
    } else {
        !token.is_empty() && !token.contains('"')
    }
}

/// First and second tokens, excluding whitespace inside a quoted identifier.
fn raw_tokens(text: &str) -> (&str, Option<&str>) {
    let take = |text: &str| unquoted_position(text, |tail| tail.starts_with(char::is_whitespace)).unwrap_or(text.len());
    let text = text.trim();
    let (first, rest) = text.split_at(take(text));
    let rest = rest.trim_start();
    (first, (!rest.is_empty()).then(|| &rest[..take(rest)]))
}

fn tokens(text: &str) -> (String, Option<String>) {
    let (name, alias) = raw_tokens(text);
    let name = match relation_parts(name) {
        Some((Some(schema), name)) => format!("{schema}.{name}"),
        Some((None, name)) => name,
        None => name.to_owned(),
    };
    (name, alias.map(unquote))
}

fn split_unquoted<'a>(text: &'a str, delimiter: &str) -> Option<(&'a str, &'a str)> {
    let at = unquoted_position(text, |tail| tail.starts_with(delimiter))?;
    Some((&text[..at], &text[at + delimiter.len()..]))
}

fn unquoted_position(text: &str, is_delimiter: impl Fn(&str) -> bool) -> Option<usize> {
    let mut quoted = false;
    text.char_indices().find_map(|(at, ch)| {
        if ch == '"' {
            // A doubled quote toggles twice, keeping the delimiters inside the identifier.
            quoted = !quoted;
        }
        (!quoted && is_delimiter(&text[at..])).then_some(at)
    })
}

fn unquote(token: &str) -> String {
    culprit_core::sql::unquote_identifier(token)
}

/// `Sort Method: quicksort  Memory: 25kB`, `Buckets: 1024  Batches: 1  Memory Usage: 9kB`, `Filter: (…)`.
fn details(node: &mut Map<String, Value>, body: &str) {
    let segments: Vec<&str> = body.split("  ").map(str::trim).filter(|s| !s.is_empty()).collect();
    let pairs: Vec<(&str, &str)> = if segments.len() > 1 && segments.iter().all(|s| s.contains(": ")) {
        segments.iter().filter_map(|s| s.split_once(": ")).collect()
    } else {
        match body.split_once(": ").or_else(|| body.strip_suffix(':').map(|k| (k, ""))) {
            Some(pair) => vec![pair],
            None => return,
        }
    };
    let hash = node.get("Node Type").and_then(Value::as_str) == Some("Hash");
    let mut previous = "";
    for (key, value) in pairs {
        let key = key.trim();
        let value = value.trim();
        match key {
            "Memory" | "Disk" if previous == "Sort Method" => {
                node.insert("Sort Space Type".into(), json!(key));
                insert_num(node, "Sort Space Used", value.trim_end_matches("kB"));
            }
            "Batches" => {
                let (now, originally) = match value.split_once(" (originally ") {
                    Some((now, orig)) => (now, Some(orig.trim_end_matches(')'))),
                    None => (value, None),
                };
                let name = if hash { "Hash Batches" } else { "HashAgg Batches" };
                insert_num(node, name, now);
                if let Some(orig) = originally {
                    insert_num(node, "Original Hash Batches", orig);
                }
            }
            "Buckets" => {
                insert_num(node, "Hash Buckets", value.split_whitespace().next().unwrap_or(value));
            }
            _ => {
                node.insert(key.to_string(), scalar(key, value));
            }
        }
        previous = key;
    }
}

fn scalar(key: &str, value: &str) -> Value {
    let number = if key.ends_with("Time") { value.trim_end_matches(" ms") } else { value };
    match number.parse::<f64>() {
        Ok(n) if n.is_finite() => json!(n),
        _ => Value::String(value.to_string()),
    }
}

fn insert_num(map: &mut Map<String, Value>, key: &str, value: &str) {
    if let Ok(n) = value.trim().parse::<f64>()
        && n.is_finite()
    {
        map.insert(key.into(), json!(n));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_scan_preserves_quoted_components_before_their_display_names_are_built() {
        let text = r#"Index Scan using "ix on ""ship""" on "sales.on hold"."orders.using part" "o on hold"  (cost=0.1..1 rows=1 width=4)"#;
        let json = to_json(text).unwrap();
        let plan = super::super::from_value(&json, culprit_core::PlanKind::Estimated, None).unwrap();
        let names = &plan.root.names;
        let relation = names.relation.as_ref().unwrap();
        assert_eq!(relation.schema.as_ref().unwrap().as_str(), "sales.on hold");
        assert_eq!(relation.relation.as_str(), "orders.using part");
        assert_eq!(names.index.as_ref().unwrap().as_str(), r#"ix on "ship""#);
        assert_eq!(names.alias.as_ref().unwrap().as_str(), "o on hold");
        assert!(plan.native().is_none());
    }

    #[test]
    fn operator_depth_is_bounded_before_building_nested_json() {
        let mut text = String::from("Result  (cost=0..1 rows=1 width=4)");
        for level in 1..=culprit_core::MAX_PLAN_DEPTH {
            let indent = " ".repeat(8 * level);
            text.push_str(&format!("\n{indent}SubPlan {level}"));
            if level == culprit_core::MAX_PLAN_DEPTH {
                assert!(to_json(&text).is_ok(), "subplan labels do not add an operator");
            }
            text.push_str(&format!("\n{indent}  ->  Result"));
        }
        assert!(text.len() < crate::MAX_PLAN_BYTES);
        assert_eq!(to_json(&text).map(drop).unwrap_err().message, culprit_core::plan::too_deep().message);
    }
}
