//! MySQL EXPLAIN FORMAT=JSON version 1 and MariaDB JSON decoding.
use std::collections::HashMap;

use culprit_model::plan::{MAX_PLAN_BYTES, condition_count, fixed_filtered_guess};

use culprit_model::plan::{NodeKind, PlanKind, PlanNode, PlanWarning, PortablePlan};
use culprit_model::{Error, PlanJoinKind, PlanRelationName, PlanTemporaryTableUse, Properties, Result, SqlIdent, t};
use serde_json::{Map, Value};

use super::{
    json_members, plan_maria,
    shape::{OPERATIONS, detect_normalized},
};

#[cfg(test)]
pub(crate) fn fixture_policy() -> culprit_model::PlanPolicy {
    crate::PLAN_POLICY
}

#[cfg(test)]
pub(crate) fn read_mysql_fixture(
    json: &str,
    kind: PlanKind,
    statement: Option<&str>,
    schema: Option<&str>,
) -> Result<PortablePlan> {
    let mut plan = parse_in(json, kind, statement, schema, fixture_policy())?;
    if plan.kind == PlanKind::Actual {
        plan.root.flag_misestimates();
    }
    plan.compute_self_costs();
    Ok(plan)
}

/// Parse EXPLAIN JSON. `schema` is the session's default database, used for unqualified tables; `statement` lets table
/// aliases resolve back to table names.
pub fn parse_in(
    json: &str,
    kind: PlanKind,
    statement: Option<&str>,
    schema: Option<&str>,
    policy: culprit_model::PlanPolicy,
) -> Result<PortablePlan> {
    if policy.id() != crate::ID {
        return Err(Error::invalid(t!("engine.plans.source_engine_mismatch")));
    }
    if json.len() > MAX_PLAN_BYTES {
        return Err(super::shape::too_large(json.len()));
    }
    // MariaDB before 11 repeats `table` members for a join; read them all (MySQL's JSON is unaffected).
    let value: Value = json_members::parse(json).map_err(|e| {
        Error::internal(culprit_model::message!(
            "provider.mysql.plan.unreadable",
            error = culprit_model::plan::json_parse_message(&e, Some(json.as_bytes()))
        ))
    })?;
    let value = super::shape::first_plan(&value);
    if value.get("operation").is_some() && value.get("access_type").is_some() && value.get("query_block").is_none() {
        super::shape::preflight_json(json, true, value)?;
        super::v2::decode(value, json, statement, schema)
    } else {
        from_normalized_json(value, json, kind, statement, schema, policy)
    }
}

/// The text boundary has already checked the original document's byte budget.
pub(crate) fn from_normalized_json(
    value: &Value,
    original: &str,
    kind: PlanKind,
    statement: Option<&str>,
    schema: Option<&str>,
    policy: culprit_model::PlanPolicy,
) -> Result<PortablePlan> {
    if detect_normalized(value)? {
        return plan_maria::parse_normalized(value, original, kind, statement, schema, policy);
    }
    let block = value
        .get("query_block")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::internal(t!("provider.mysql.plan.no_query_block", server = policy.label())))?;
    let context = Context::new(statement, schema);
    let mut next_id = 0;
    let root = query_block(block, &context, &mut next_id);

    let mut props = Properties::new();
    if let Some(cost) = block.get("cost_info").and_then(|c| c.get("query_cost")) {
        props.insert("query_cost".into(), scalar_text(cost));
    }
    if let Some(message) = block.get("message").and_then(Value::as_str) {
        props.insert("message".into(), message.into());
    }
    Ok(PortablePlan {
        facts: Default::default(),
        view: None,
        engine: crate::ID,
        kind,
        statement: statement.map(str::to_string),
        total_cost: root.subtree_cost,
        root,
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props,
        raw: Some(original.into()),
        insights: None,
    })
}

pub(crate) struct Context {
    pub aliases: HashMap<String, (Option<String>, String)>,
    pub schema: Option<String>,
}

impl Context {
    pub fn new(statement: Option<&str>, schema: Option<&str>) -> Context {
        Context { aliases: statement.map(aliases).unwrap_or_default(), schema: schema.map(str::to_string) }
    }

    /// Native table names can be aliases. Internal steps have no catalog relation.
    pub(super) fn table(&self, node: &mut PlanNode, name: &str, index: Option<String>) {
        node.index = index;
        if name.is_empty() || name.starts_with('<') {
            return;
        }
        node.names.index = node.index.as_deref().and_then(|name| SqlIdent::new(name).ok());
        let (schema, table) = match self.aliases.get(&name.to_ascii_lowercase()) {
            Some((schema, table)) => {
                if table != name {
                    node.names.alias = SqlIdent::new(name).ok();
                }
                (schema.as_deref().or(self.schema.as_deref()), table.as_str())
            }
            None => (self.schema.as_deref(), name),
        };
        node.object = Some(schema.map_or_else(|| table.to_owned(), |schema| format!("{schema}.{table}")));
        node.names.relation = relation(schema, table);
    }
}

pub(super) fn relation(schema: Option<&str>, table: &str) -> Option<PlanRelationName> {
    Some(PlanRelationName {
        catalog: None,
        schema: schema.map(SqlIdent::new).transpose().ok()?,
        relation: SqlIdent::new(table).ok()?,
    })
}

pub(crate) fn new_node(id: &mut u32, op: &str, kind: NodeKind) -> PlanNode {
    let mut node = PlanNode {
        facts: Default::default(),
        id: *id,
        names: Default::default(),
        op: op.to_string(),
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
        warnings: Vec::new(),
        props: Properties::new(),
        children: Vec::new(),
    };
    node.set_stated_rows(None);
    *id += 1;
    node
}

fn query_block(block: &Map<String, Value>, cx: &Context, id: &mut u32) -> PlanNode {
    let mut root = new_node(id, "Query block", NodeKind::Other);
    if let Some(select_id) = block.get("select_id") {
        root.props.insert("select_id".into(), scalar_text(select_id));
    }
    if let Some(message) = block.get("message").and_then(Value::as_str) {
        root.detail = Some(message.to_string());
    }
    root.children = operations(block, cx, id);
    if let Some(union) = block.get("union_result").and_then(Value::as_object) {
        root.children.push(union_result(union, cx, id));
    }
    let children: f64 = root.children.iter().map(|c| c.subtree_cost).sum();
    let query_cost = block.get("cost_info").and_then(|c| number(c, "query_cost")).unwrap_or(0.0);
    root.subtree_cost = query_cost.max(children);
    root.set_stated_rows(root.children.last().and_then(PlanNode::stated_rows));
    // Scalar subqueries in the SELECT list; DEPENDENT and not cacheable ones re-run for every row.
    for sub in block.get("select_list_subqueries").and_then(Value::as_array).into_iter().flatten() {
        if let Some(inner) = sub.get("query_block").and_then(Value::as_object) {
            let mut child = query_block(inner, cx, id);
            for flag in ["dependent", "cacheable"] {
                if let Some(v) = sub.get(flag) {
                    child.props.insert(flag.into(), scalar_text(v));
                }
            }
            if let Some(attrs) = sub.as_object() {
                copy_node_facts(attrs, &mut child);
            }
            child.op = subquery_label(sub).into();
            root.subtree_cost = root.subtree_cost.max(children + child.subtree_cost);
            root.children.push(child);
        }
    }
    root
}

/// What a subquery block is called in the diagram: whether it re-runs per row is the thing to know about it.
fn subquery_label(sub: &Value) -> &'static str {
    if sub.get("dependent").and_then(Value::as_bool) == Some(true) { "Dependent subquery" } else { "Subquery" }
}

/// The operations directly inside `map`: at most one of the wrappers, which in turn hold the next level.
fn operations(map: &Map<String, Value>, cx: &Context, id: &mut u32) -> Vec<PlanNode> {
    let mut out = Vec::new();
    for key in OPERATIONS {
        let Some(value) = map.get(key) else { continue };
        match key {
            "table" => {
                if let Some(table) = value.as_object() {
                    out.push(table_node(table, cx, id));
                }
            }
            "nested_loop" => out.push(nested_loop(value, cx, id)),
            _ => {
                if let Some(inner) = value.as_object() {
                    out.push(wrapper(key, inner, cx, id));
                }
            }
        }
    }
    out
}

fn wrapper(key: &str, map: &Map<String, Value>, cx: &Context, id: &mut u32) -> PlanNode {
    let filesort = flag(map, "using_filesort");
    let temporary = flag(map, "using_temporary_table");
    let (op, kind) = match key {
        "ordering_operation" if filesort => ("Sort", NodeKind::Sort),
        "ordering_operation" => ("Ordered read", NodeKind::Other),
        "grouping_operation" => ("Group", NodeKind::Aggregate),
        "duplicates_removal" => ("Distinct", NodeKind::Aggregate),
        "windowing" => ("Window", NodeKind::Compute),
        _ => ("Buffer result", NodeKind::Spool),
    };
    let mut node = new_node(id, op, kind);
    let mut detail = Vec::new();
    if filesort {
        detail.push("using filesort");
    }
    if temporary {
        // Native plan strategy only. Storage engines, versioned limits and mmap paths need independent evidence;
        // neither this marker nor filesort establishes disk work or a memory-limit cause.
        detail.push("using temporary table");
    }
    if !detail.is_empty() {
        node.detail = Some(detail.join(", "));
    }
    node.children = operations(map, cx, id);
    let sort_cost = map.get("cost_info").and_then(|c| number(c, "sort_cost")).unwrap_or(0.0);
    node.subtree_cost = sort_cost + node.children.iter().map(|c| c.subtree_cost).sum::<f64>();
    node.set_stated_rows(node.children.last().and_then(PlanNode::stated_rows));
    copy_node_facts(map, &mut node);
    if temporary {
        node.facts_mut().temporary_table = Some(match key {
            "grouping_operation" => PlanTemporaryTableUse::Grouping,
            "duplicates_removal" => PlanTemporaryTableUse::DuplicateRemoval,
            "ordering_operation" => PlanTemporaryTableUse::Ordering,
            _ => PlanTemporaryTableUse::Unknown,
        });
    }
    node
}

fn nested_loop(value: &Value, cx: &Context, id: &mut u32) -> PlanNode {
    let mut node = new_node(id, "Nested loop", NodeKind::Join);
    node.children = value
        .as_array()
        .map(|items| items.iter().filter_map(Value::as_object).flat_map(|item| operations(item, cx, id)).collect())
        .unwrap_or_default();
    // A table's rows examined are per scan of it, and its rows produced count the join up to it. Joined row by row (or
    // a batch of keys at a time, Batched Key Access), it is scanned once per row the tables before it produce; behind a
    // block nested loop or hash join buffer, once per buffer fill (the plan doesn't say how many fills; count one).
    let mut prefix = 1.0;
    for child in node.children.iter_mut() {
        let read_once = child.facts().join_buffer.as_ref().is_some_and(|b| !b.contains("Batched Key Access"));
        if prefix > 1.0 && !read_once && child.facts().rows_produced_per_join.is_some() {
            child.est_executions = prefix;
            child.est_rows /= prefix;
            child.rows_read = child.rows_read.map(|per_scan| per_scan * prefix);
        }
        prefix = child.est_rows_total();
    }
    node.subtree_cost = node.children.iter().map(|c| c.subtree_cost).sum();
    node.set_stated_rows(node.children.last().and_then(PlanNode::stated_rows_total));
    node
}

fn union_result(map: &Map<String, Value>, cx: &Context, id: &mut u32) -> PlanNode {
    let mut node = new_node(id, "Union", NodeKind::Other);
    if flag(map, "using_temporary_table") {
        node.detail = Some("using temporary table".into());
        node.facts_mut().temporary_table = Some(PlanTemporaryTableUse::Materialization);
    }
    node.facts_mut().filesort = map.get("using_filesort").and_then(Value::as_bool);
    node.children = map
        .get("query_specifications")
        .and_then(Value::as_array)
        .map(|specs| {
            specs
                .iter()
                .filter_map(|s| s.get("query_block").and_then(Value::as_object))
                .map(|block| query_block(block, cx, id))
                .collect()
        })
        .unwrap_or_default();
    node.subtree_cost = node.children.iter().map(|c| c.subtree_cost).sum();
    node
}

fn table_node(table: &Map<String, Value>, cx: &Context, id: &mut u32) -> PlanNode {
    let access = text(table, "access_type").unwrap_or_default().to_ascii_lowercase();
    let (op, kind) = access_op(&access, table);
    let mut node = new_node(id, op, kind);
    let name = text(table, "table_name").unwrap_or_default();
    cx.table(&mut node, &name, text(table, "key"));
    if node.object.is_none() && !name.is_empty() {
        node.detail = Some(name.clone());
    }
    // A message where a table would be ("No tables used", "Impossible WHERE"): the step is the message.
    if name.is_empty()
        && access.is_empty()
        && let Some(message) = text(table, "message")
    {
        node.op = message;
    }
    if flag(table, "using_index") {
        node.detail = Some(match node.detail.take() {
            Some(d) => format!("{d}, covering index"),
            None => "covering index".into(),
        });
    }
    let key_parts = strings(table, "used_key_parts");
    node.facts_mut().used_key_parts = key_parts.clone();
    let refs = strings(table, "ref");
    node.seek_predicate = match (key_parts.is_empty(), refs.is_empty(), kind) {
        (false, false, _) => Some(format!("{} = {}", key_parts.join(", "), refs.join(", "))),
        (false, true, NodeKind::Seek) => Some(format!("range on {}", key_parts.join(", "))),
        _ => None,
    };
    node.predicate = text(table, "attached_condition").map(|c| unquote(&c));

    // Per scan, and the join's rows so far: `nested_loop` counts a joined table's scans.
    let examined = number_field(table, "rows_examined_per_scan");
    let produced = number_field(table, "rows_produced_per_join");
    node.rows_read = examined;
    node.set_stated_rows(produced.or(examined));
    let filtered = number_field(table, "filtered");
    node.facts_mut().estimated_filtered_percent = filtered.and_then(culprit_model::plan::facts::percentage);
    // MySQL's fixed guesses for conditions it has no statistics on say nothing about how much the filter keeps.
    let conditions = node.predicate.as_deref().map_or(1, condition_count);
    if (kind == NodeKind::Scan || (kind == NodeKind::Seek && node.predicate.is_some()))
        && let (Some(examined), Some(filtered)) = (examined, filtered)
        && examined >= 1_000.0
        && filtered < 10.0
        && !fixed_filtered_guess(filtered, conditions)
    {
        node.warnings.push(PlanWarning::ResidualPredicate);
    }

    let own = table
        .get("cost_info")
        .map(|c| number(c, "read_cost").unwrap_or(0.0) + number(c, "eval_cost").unwrap_or(0.0))
        .unwrap_or(0.0);
    let mut children = Vec::new();
    if let Some(block) =
        table.get("materialized_from_subquery").and_then(|m| m.get("query_block")).and_then(Value::as_object)
    {
        children.push(query_block(block, cx, id));
    }
    for sub in table.get("attached_subqueries").and_then(Value::as_array).into_iter().flatten() {
        if let Some(block) = sub.get("query_block").and_then(Value::as_object) {
            let mut child = query_block(block, cx, id);
            // DEPENDENT and not cacheable: the subquery re-runs for every row of this table.
            for flag in ["dependent", "cacheable", "using_temporary_table"] {
                if let Some(v) = sub.get(flag) {
                    child.props.insert(flag.into(), scalar_text(v));
                }
            }
            if let Some(attrs) = sub.as_object() {
                copy_node_facts(attrs, &mut child);
            }
            child.op = subquery_label(sub).into();
            children.push(child);
        }
    }
    node.subtree_cost = own + children.iter().map(|c| c.subtree_cost).sum::<f64>();
    node.children = children;
    copy_node_facts(table, &mut node);
    if table
        .get("materialized_from_subquery")
        .and_then(|value| value.get("query_block"))
        .and_then(Value::as_object)
        .is_some()
    {
        node.facts_mut().temporary_table = Some(PlanTemporaryTableUse::Materialization);
    }
    if let Some(cost) = table.get("cost_info").and_then(Value::as_object) {
        for (k, v) in cost {
            node.props.insert(k.clone(), scalar_text(v));
        }
    }
    node
}

pub(crate) fn access_op(access: &str, table: &Map<String, Value>) -> (&'static str, NodeKind) {
    match access {
        "all" => ("Table scan", NodeKind::Scan),
        "index" => ("Index scan", NodeKind::Scan),
        "range" => ("Index range scan", NodeKind::Seek),
        "ref" | "ref_or_null" => ("Index lookup", NodeKind::Seek),
        "eq_ref" => ("Unique index lookup", NodeKind::Seek),
        "const" | "system" => ("Constant row", NodeKind::Seek),
        "fulltext" => ("Full-text index lookup", NodeKind::Seek),
        "index_merge" => ("Index merge", NodeKind::Seek),
        "unique_subquery" | "index_subquery" => ("Subquery index lookup", NodeKind::Seek),
        _ if table.get("message").is_some() => ("Table", NodeKind::Other),
        _ => ("Table access", NodeKind::Other),
    }
}

/// MySQL quotes every identifier in conditions; `\`shop\`.\`orders\`.\`status\`` reads better (and parses) without them.
pub fn unquote(condition: &str) -> String {
    condition.replace('`', "")
}

pub(crate) fn copy_node_facts(map: &Map<String, Value>, node: &mut PlanNode) {
    copy_scalars(map, &mut node.props);
    let facts = node.facts_mut();
    if let Some(value) = map.get("using_filesort").and_then(Value::as_bool) {
        facts.filesort = Some(value);
    }
    if flag(map, "using_temporary_table") && facts.temporary_table.is_none() {
        facts.temporary_table = Some(PlanTemporaryTableUse::Unknown);
    }
    if let Some(value) = number_field(map, "rows_produced_per_join").and_then(culprit_model::plan::facts::nonnegative) {
        facts.rows_produced_per_join = Some(value);
    }
    if let Some(value) = map.get("dependent").and_then(Value::as_bool) {
        facts.dependent = Some(value);
    }
    if let Some(value) = map.get("cacheable").and_then(Value::as_bool) {
        facts.cacheable = Some(value);
    }
    if let Some(value) = map.get("not_exists").and_then(Value::as_bool) {
        facts.anti_join = Some(value);
        if value {
            facts.join_kind = Some(PlanJoinKind::Anti);
        }
    }
    if let Some(value) = map.get("using_join_buffer").and_then(Value::as_str) {
        facts.join_buffer = Some(value.into());
    }
    if let Some(value) = map.get("table_name").and_then(Value::as_str) {
        facts.table_alias = Some(value.into());
    }
    if let Some(values) = map.get("possible_keys").and_then(Value::as_array) {
        facts.possible_index_names = values.iter().filter_map(Value::as_str).map(str::to_string).collect();
    }
}

pub(crate) fn copy_scalars(map: &Map<String, Value>, props: &mut Properties) {
    for (key, value) in map {
        if matches!(key.as_str(), "table_name" | "access_type" | "key" | "attached_condition" | "cost_info") {
            continue;
        }
        let text = match value {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Array(items) if items.iter().all(Value::is_string) => {
                items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")
            }
            _ => continue,
        };
        props.insert(key.clone(), text);
    }
}

pub(crate) fn text(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key).and_then(Value::as_str).map(str::to_string)
}

pub(crate) fn flag(map: &Map<String, Value>, key: &str) -> bool {
    map.get(key).and_then(Value::as_bool).unwrap_or(false)
}

pub(crate) fn strings(map: &Map<String, Value>, key: &str) -> Vec<String> {
    map.get(key)
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).map(unquote).collect())
        .unwrap_or_default()
}

/// MySQL prints most numbers as strings ("1234.50").
fn number(value: &Value, key: &str) -> Option<f64> {
    value.get(key).and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
}

pub(crate) fn number_field(map: &Map<String, Value>, key: &str) -> Option<f64> {
    map.get(key).and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
}

pub(crate) fn scalar_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

const NOT_ALIASES: [&str; 22] = [
    "where",
    "join",
    "inner",
    "left",
    "right",
    "cross",
    "straight_join",
    "natural",
    "on",
    "using",
    "group",
    "order",
    "limit",
    "having",
    "union",
    "for",
    "lock",
    "window",
    "set",
    "outer",
    "force",
    "use",
];

/// Table aliases from FROM/JOIN/UPDATE/INTO clauses: `orders o` → `o` → (None, "orders").
pub fn aliases(statement: &str) -> HashMap<String, (Option<String>, String)> {
    let tokens = tokenize(statement);
    let mut out = HashMap::new();
    let mut i = 0;
    while i < tokens.len() {
        let token = tokens[i].to_ascii_lowercase();
        let starts_table = matches!(token.as_str(), "from" | "join" | "update" | "into" | "straight_join")
            || (token == "," && in_from_list(&tokens, i));
        if !starts_table || i + 1 >= tokens.len() {
            i += 1;
            continue;
        }
        let Some((schema, table)) = relation_token(&tokens[i + 1]) else {
            i += 1;
            continue;
        };
        out.insert(table.to_ascii_lowercase(), (schema.clone(), table.clone()));
        let mut j = i + 2;
        if tokens.get(j).is_some_and(|t| t.eq_ignore_ascii_case("as")) {
            j += 1;
        }
        if let Some((alias, lower)) = tokens.get(j).and_then(|raw| {
            let alias = identifier(raw)?;
            Some((raw, alias.to_ascii_lowercase()))
        }) && (alias.starts_with('`') || !NOT_ALIASES.contains(&lower.as_str()))
        {
            out.insert(lower, (schema, table));
        }
        i = j;
    }
    out
}

fn relation_token(raw: &str) -> Option<(Option<String>, String)> {
    let (schema, table, tail) = relation_prefix(raw)?;
    tail.is_empty().then_some((schema, table))
}

pub(super) fn relation_prefix(raw: &str) -> Option<(Option<String>, String, &str)> {
    let (first, rest) = identifier_prefix(raw)?;
    if let Some(second) = rest.strip_prefix('.') {
        let (table, rest) = identifier_prefix(second)?;
        Some((Some(first), table, rest))
    } else {
        Some((None, first, rest))
    }
}

/// A MySQL plan or statement token, with its backtick delimiters decoded.
pub(super) fn identifier_prefix(raw: &str) -> Option<(String, &str)> {
    let (token, rest) = raw.split_at(identifier_end(raw)?);
    let decoded =
        if token.starts_with('`') { culprit_model::dialect::clean_identifier(token) } else { token.to_owned() };
    if !culprit_model::plan::is_valid_decoded_plan_ident(&decoded) {
        return None;
    }
    Some((decoded, rest))
}

fn identifier(raw: &str) -> Option<String> {
    let (name, rest) = identifier_prefix(raw)?;
    rest.is_empty().then_some(name)
}

fn identifier_end(raw: &str) -> Option<usize> {
    if raw.starts_with('`') {
        return culprit_model::dialect::quoted_end(raw.as_bytes(), 0, b'`', false).ok().filter(|end| *end > 2);
    }
    let first = raw.chars().next()?;
    if !(first.is_alphabetic() || matches!(first, '_' | '$')) {
        return None;
    }
    Some(
        raw.char_indices()
            .find(|&(_, ch)| !(ch.is_alphanumeric() || matches!(ch, '_' | '$')))
            .map_or(raw.len(), |(at, _)| at),
    )
}

/// A comma separates tables only between FROM and the next clause keyword.
fn in_from_list(tokens: &[String], comma: usize) -> bool {
    for t in tokens[..comma].iter().rev() {
        match t.to_ascii_lowercase().as_str() {
            "from" => return true,
            "select" | "where" | "group" | "order" | "having" | "set" | "values" | "(" | ")" => return false,
            _ => {}
        }
    }
    false
}

fn tokenize(sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = sql.chars().peekable();
    let flush = |current: &mut String, out: &mut Vec<String>| {
        if !current.is_empty() {
            out.push(std::mem::take(current));
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' => {
                flush(&mut current, &mut out);
                for d in chars.by_ref() {
                    if d == c {
                        break;
                    }
                }
                out.push("''".into());
            }
            '`' => {
                current.push(c);
                for d in chars.by_ref() {
                    current.push(d);
                    if d == '`' {
                        break;
                    }
                }
            }
            c if c.is_whitespace() => flush(&mut current, &mut out),
            ',' | '(' | ')' | ';' | '=' => {
                flush(&mut current, &mut out);
                out.push(c.to_string());
            }
            _ => current.push(c),
        }
    }
    flush(&mut current, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // What a plan the server returned in a shape Culprit can't read says, word for word: the messages come from
    // locales/en.json.
    #[test]
    fn unreadable_plans_say_why_in_english() {
        let error = read_mysql_fixture("{\"query_block\":", PlanKind::Estimated, None, None).unwrap_err();
        assert!(error.message.starts_with("The server returned a plan Culprit cannot read: "), "{}", error.message);
        assert_eq!(
            read_mysql_fixture("{}", PlanKind::Estimated, None, None).unwrap_err().message,
            "MySQL plan has no query_block"
        );
        let maria = serde_json::json!({"query_optimization": {"r_total_time_ms": 0.1}});
        assert_eq!(
            crate::plan::plan_maria::read_mariadb_fixture(&maria, "{}", PlanKind::Actual, None, None)
                .unwrap_err()
                .message,
            "MariaDB plan has no query_block"
        );
    }

    #[test]
    fn structural_advice_survives_removing_raw_display_properties() {
        let json = r#"{"query_block":{"nested_loop":[
            {"table":{"table_name":"customers","access_type":"ALL","rows_examined_per_scan":2,"rows_produced_per_join":2,"filtered":100}},
            {"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":100000,
            "rows_produced_per_join":4,"filtered":0.004,"possible_keys":["ix, with, commas","ix_customer"],
            "using_join_buffer":"hash join","not_exists":true,"attached_condition":"orders.customer_id = customers.id",
            "cost_info":{"read_cost":"100","eval_cost":"10"}}}]}}"#;
        let mut p = read_mysql_fixture(json, PlanKind::Estimated, None, Some("shop")).unwrap();
        let node = p.nodes().into_iter().find(|n| n.object.as_deref() == Some("shop.orders")).unwrap();
        assert_eq!(node.facts().possible_index_names, vec!["ix, with, commas", "ix_customer"]);
        assert_eq!(node.facts().join_kind, Some(PlanJoinKind::Anti));
        let insights = super::super::temporary_tests::insights(&p);
        assert!(insights.iter().any(|i| i.rule.as_str() == "join-buffer"));
        let expected = serde_json::to_value(insights).unwrap();
        fn clear(n: &mut PlanNode) {
            n.props.clear();
            for c in &mut n.children {
                clear(c);
            }
        }
        clear(&mut p.root);
        p.props.clear();
        assert_eq!(serde_json::to_value(super::super::temporary_tests::insights(&p)).unwrap(), expected);
    }

    #[test]
    fn mysql_and_mariadb_json_use_decoded_table_and_index_components() {
        let sql = "SELECT * FROM `store.on hold`.`orders``x.with dots` AS `placed using code`";
        for fields in [
            serde_json::json!({"rows_examined_per_scan":1,"rows_produced_per_join":1,"filtered":100}),
            serde_json::json!({"loops":1,"rows":1,"filtered":100}),
        ] {
            let mut table = fields;
            table["table_name"] = "placed using code".into();
            table["access_type"] = "ref".into();
            table["key"] = "ix with ` and .".into();
            let json = serde_json::json!({"query_block":{"select_id":1,"table":table}}).to_string();
            let plan = read_mysql_fixture(&json, PlanKind::Estimated, Some(sql), Some("default")).unwrap();
            let names = &plan.nodes().into_iter().find(|node| node.names.relation.is_some()).unwrap().names;
            let relation = names.relation.as_ref().unwrap();
            assert_eq!(relation.schema.as_ref().unwrap().as_str(), "store.on hold");
            assert_eq!(relation.relation.as_str(), "orders`x.with dots");
            assert_eq!(names.index.as_ref().unwrap().as_str(), "ix with ` and .");
            assert_eq!(names.alias.as_ref().unwrap().as_str(), "placed using code");
        }
    }

    #[test]
    fn native_mysql_and_mariadb_filter_facts_survive_display_property_changes() {
        for json in [
            r#"{"query_block":{"select_id":1,"table":{"table_name":"orders","access_type":"ALL","rows_examined_per_scan":10000,"rows_produced_per_join":1,"filtered":"0.004","attached_condition":"orders.state = 'open'"}}}"#,
            r#"{"query_block":{"select_id":1,"table":{"table_name":"orders","access_type":"ALL","loops":1,"rows":10000,"filtered":0.004,"attached_condition":"orders.state = 'open'"}}}"#,
        ] {
            let mut plan = read_mysql_fixture(
                json,
                PlanKind::Estimated,
                Some("SELECT * FROM orders WHERE state = 'open'"),
                Some("shop"),
            )
            .unwrap();
            fn check(node: &mut PlanNode) -> bool {
                if node.kind == NodeKind::Scan {
                    assert_eq!(node.facts().estimated_filtered_percent, Some(0.004));
                    let before = node.kept_share();
                    assert_eq!(before, Some(0.004 / 100.0));
                    node.props.insert("filtered".into(), "90".into());
                    assert_eq!(node.kept_share(), before);
                    return true;
                }
                node.children.iter_mut().any(check)
            }
            assert!(check(&mut plan.root));
        }
    }

    #[test]
    fn a_plan_without_tables_says_so() {
        let json = r#"{"query_block":{"select_id":1,"table":{"message":"No tables used"}}}"#;
        let plan = read_mysql_fixture(json, PlanKind::Estimated, Some("SELECT SLEEP(1)"), Some("shop")).unwrap();
        let mut nodes = vec![&plan.root];
        let mut found = false;
        while let Some(n) = nodes.pop() {
            assert!(n.object.as_deref() != Some("shop."), "no empty table name");
            found |= n.op == "No tables used";
            nodes.extend(n.children.iter());
        }
        assert!(found, "{:?}", plan.root);
    }

    const SCAN: &str = r#"{
      "query_block": {
        "select_id": 1,
        "cost_info": {"query_cost": "50352.75"},
        "ordering_operation": {
          "using_filesort": true,
          "table": {
            "table_name": "o",
            "access_type": "ALL",
            "rows_examined_per_scan": 497280,
            "rows_produced_per_join": 4972,
            "filtered": "1.00",
            "cost_info": {"read_cost": "49855.47", "eval_cost": "497.28", "prefix_cost": "50352.75", "data_read_per_join": "3M"},
            "used_columns": ["id", "promo_code", "total"],
            "attached_condition": "(`shop`.`o`.`promo_code` = 'SPRING')"
          }
        }
      }
    }"#;

    const JOIN: &str = r#"{
      "query_block": {
        "select_id": 1,
        "cost_info": {"query_cost": "120.10"},
        "nested_loop": [
          {"table": {"table_name": "c", "access_type": "const", "key": "PRIMARY", "used_key_parts": ["id"], "ref": ["const"],
                     "rows_examined_per_scan": 1, "rows_produced_per_join": 1, "filtered": "100.00",
                     "cost_info": {"read_cost": "0.00", "eval_cost": "0.10", "prefix_cost": "0.00"}}},
          {"table": {"table_name": "orders", "access_type": "ref", "key": "fk_orders_customer", "used_key_parts": ["customer_id"],
                     "ref": ["const"], "rows_examined_per_scan": 12, "rows_produced_per_join": 12, "filtered": "100.00",
                     "using_index": true,
                     "cost_info": {"read_cost": "118.00", "eval_cost": "2.00", "prefix_cost": "120.10"}}}
        ]
      }
    }"#;

    #[test]
    fn parses_a_sorted_full_scan() {
        let sql = "SELECT o.id, o.total FROM orders o WHERE o.promo_code = 'SPRING' ORDER BY o.total DESC";
        let plan = read_mysql_fixture(SCAN, PlanKind::Estimated, Some(sql), Some("shop")).unwrap();
        assert_eq!(plan.engine, crate::ID);
        assert!((plan.total_cost - 50352.75).abs() < 0.01);
        let sort = &plan.root.children[0];
        assert_eq!(sort.op, "Sort");
        assert_eq!(sort.detail.as_deref(), Some("using filesort"));
        let scan = &sort.children[0];
        assert_eq!(scan.kind, NodeKind::Scan);
        assert_eq!(scan.object.as_deref(), Some("shop.orders"));
        assert_eq!(scan.predicate.as_deref(), Some("(shop.o.promo_code = 'SPRING')"));
        assert_eq!(scan.rows_read, Some(497_280.0));
        assert_eq!(scan.est_rows, 4972.0);
        assert!(scan.warnings.contains(&PlanWarning::ResidualPredicate));
        assert_eq!(plan.hottest().unwrap().id, scan.id);
    }

    #[test]
    fn guessed_filters_are_not_flagged() {
        // Two conditions without statistics: MySQL multiplies its 10% guesses into 1.00, which says nothing.
        let guessed = SCAN.replace(
            "(`shop`.`o`.`promo_code` = 'SPRING')",
            "((`shop`.`o`.`promo_code` = 'SPRING') and (`shop`.`o`.`channel` = 'web'))",
        );
        let plan = read_mysql_fixture(&guessed, PlanKind::Estimated, None, Some("shop")).unwrap();
        assert!(!plan.root.children[0].children[0].warnings.contains(&PlanWarning::ResidualPredicate));
        // One condition can't make 1.00 from guesses: that share comes from statistics.
        let plan = read_mysql_fixture(SCAN, PlanKind::Estimated, None, Some("shop")).unwrap();
        assert!(plan.root.children[0].children[0].warnings.contains(&PlanWarning::ResidualPredicate));
    }

    #[test]
    fn parses_a_join_with_lookups() {
        let sql = "SELECT * FROM customers c JOIN orders ON orders.customer_id = c.id WHERE c.id = 7";
        let plan = read_mysql_fixture(JOIN, PlanKind::Estimated, Some(sql), Some("shop")).unwrap();
        let join = &plan.root.children[0];
        assert_eq!(join.kind, NodeKind::Join);
        assert_eq!(join.children.len(), 2);
        let lookup = &join.children[1];
        assert_eq!(lookup.kind, NodeKind::Seek);
        assert_eq!(lookup.object.as_deref(), Some("shop.orders"));
        assert_eq!(lookup.index.as_deref(), Some("fk_orders_customer"));
        assert_eq!(lookup.seek_predicate.as_deref(), Some("customer_id = const"));
        assert_eq!(lookup.detail.as_deref(), Some("covering index"));
        assert_eq!(join.children[0].object.as_deref(), Some("shop.customers"));
    }

    #[test]
    fn a_step_without_rows_has_an_unknown_estimate() {
        let json = r#"{"query_block": {"union_result": {"using_temporary_table": true, "query_specifications": [
            {"query_block": {"select_id": 1, "table": {"table_name": "o", "access_type": "ALL",
                "rows_examined_per_scan": 1000, "rows_produced_per_join": 1000, "filtered": "100.00"}}},
            {"query_block": {"select_id": 2, "table": {"message": "No tables used"}}}
        ]}}}"#;
        let plan = read_mysql_fixture(json, PlanKind::Estimated, None, Some("shop")).unwrap();
        let unknown = |node: &PlanNode| node.facts().estimated_rows_unavailable;
        let union = &plan.root.children[0];
        assert!(unknown(union) && unknown(&plan.root), "MySQL gives a UNION no rows");
        let [read, message] = union.children.as_slice() else { panic!("{union:?}") };
        assert!(!unknown(read) && !unknown(&read.children[0]));
        assert!(unknown(message) && unknown(&message.children[0]));
    }

    #[test]
    fn joined_tables_count_their_scans() {
        // Each order looks up its customer (1,000 lookups of one row); the items are read once into a hash join buffer.
        let json = r#"{"query_block": {"select_id": 1, "cost_info": {"query_cost": "9000.00"}, "nested_loop": [
          {"table": {"table_name": "o", "access_type": "ALL", "rows_examined_per_scan": 1000,
                     "rows_produced_per_join": 1000, "filtered": "100.00"}},
          {"table": {"table_name": "c", "access_type": "eq_ref", "key": "PRIMARY", "used_key_parts": ["id"],
                     "ref": ["shop.o.customer_id"], "rows_examined_per_scan": 1, "rows_produced_per_join": 1000,
                     "filtered": "100.00"}},
          {"table": {"table_name": "i", "access_type": "ALL", "rows_examined_per_scan": 5000,
                     "rows_produced_per_join": 500000, "filtered": "10.00", "using_join_buffer": "hash join",
                     "attached_condition": "(`shop`.`i`.`order_id` = `shop`.`o`.`id`)"}}
        ]}}"#;
        let plan = read_mysql_fixture(json, PlanKind::Estimated, None, Some("shop")).unwrap();
        let join = &plan.root.children[0];
        let (lookup, buffered) = (&join.children[1], &join.children[2]);
        assert_eq!((lookup.est_executions, lookup.est_rows, lookup.rows_read), (1000.0, 1.0, Some(1000.0)));
        assert_eq!((buffered.est_executions, buffered.rows_read), (1.0, Some(5000.0)));
        assert_eq!(buffered.est_rows_total(), 500_000.0);
        assert_eq!(join.est_rows, 500_000.0);
    }

    #[test]
    fn resolves_aliases() {
        let a = aliases(
            "SELECT * FROM `shop`.`orders` AS o, customers c LEFT JOIN products p ON p.id = o.product_id WHERE x = 'from y'",
        );
        assert_eq!(a.get("o"), Some(&(Some("shop".into()), "orders".into())));
        assert_eq!(a.get("c"), Some(&(None, "customers".into())));
        assert_eq!(a.get("p"), Some(&(None, "products".into())));
        assert!(!a.contains_key("y"));
    }
}
