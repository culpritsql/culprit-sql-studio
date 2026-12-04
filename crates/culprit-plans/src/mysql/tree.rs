//! `EXPLAIN ANALYZE` output (the TREE format with measured times) into Culprit's plan model.
//!
//! ```text
//! -> Sort: o.total DESC  (cost=50352 rows=497280) (actual time=180..181 rows=12 loops=1)
//!     -> Filter: (o.promo_code = 'SPRING')  (cost=50352 rows=4973) (actual time=0.9..179 rows=12 loops=1)
//!         -> Table scan on o  (cost=50352 rows=497280) (actual time=0.07..141 rows=500000 loops=1)
//! ```
//! Estimates and measurements are per loop; Culprit's model wants totals for actual rows and time.

use culprit_core::engines::ids;

use std::collections::HashMap;

use culprit_core::{
    Error, NodeKind, Plan, PlanJoinKind, PlanKind, PlanNode, PlanWarning, PortablePlan, Properties, Result, t,
};

use crate::mysql::{Context, identifier_prefix, relation, relation_prefix, unquote};
use culprit_core::plan_facts::PlanTemporaryTableUse;

struct Line<'a> {
    depth: usize,
    text: &'a str,
}

fn operator_lines(tree: &str) -> impl Iterator<Item = Line<'_>> {
    tree.lines().filter_map(|line| {
        let trimmed = line.trim_start();
        let text = trimmed.strip_prefix("-> ")?;
        Some(Line { depth: (line.len() - trimmed.len()) / 4, text: text.trim_end() })
    })
}

pub(crate) fn require_operator_depth(tree: &str) -> Result<()> {
    let mut ancestors = Vec::new();
    let mut first_depth = 0;
    let mut other_depth = 0;
    let mut other_root = false;
    let mut root_is_query = false;
    for line in operator_lines(tree) {
        while ancestors.last().is_some_and(|indent| *indent >= line.depth) {
            ancestors.pop();
        }
        if ancestors.is_empty() {
            if first_depth == 0 {
                root_is_query = split_op(operator_text(line.text).0).0 == "Query";
            } else {
                other_root = true;
            }
        }
        ancestors.push(line.depth);
        if other_root {
            other_depth = other_depth.max(ancestors.len());
        } else {
            first_depth = first_depth.max(ancestors.len());
        }
        let first = first_depth + usize::from(other_root && !root_is_query);
        let other = other_depth + usize::from(other_root);
        if first.max(other) > culprit_core::MAX_PLAN_DEPTH {
            return Err(culprit_core::plan::too_deep());
        }
    }
    Ok(())
}

pub fn parse(tree: &str, statement: Option<&str>, schema: Option<&str>) -> Result<Plan> {
    let lines: Vec<_> = operator_lines(tree).collect();
    if lines.is_empty() {
        return Err(Error::internal(t!("provider.mysql.explain.no_plan.explain_analyze")));
    }
    let context = Context::new(statement, schema);
    let mut next_id = 0;
    let mut index = 0;
    let (mut root, first_depth) = build(&lines, &mut index, &context, &mut next_id, 1)?;
    // Several top-level lines (rare) hang under one synthetic root.
    while index < lines.len() {
        let (sibling, _) = build(&lines, &mut index, &context, &mut next_id, 2)?;
        if root.op != "Query" {
            if first_depth == culprit_core::MAX_PLAN_DEPTH {
                return Err(culprit_core::plan::too_deep());
            }
            let mut wrapper = blank(next_id, "Query", NodeKind::Other);
            next_id += 1;
            wrapper.children.push(root);
            root = wrapper;
        }
        root.children.push(sibling);
    }
    fill_missing_costs(&mut root);
    root.flag_misestimates();
    let mut props = Properties::new();
    // The root's time is the statement's: the same name every engine uses.
    let elapsed_ms = root.act_time_ms.or_else(|| root.children.iter().filter_map(|c| c.act_time_ms).reduce(f64::max));
    if let Some(ms) = elapsed_ms {
        props.insert("ElapsedMs".into(), ms.to_string());
    }
    let mut plan = Plan::new(PortablePlan {
        facts: culprit_core::PlanFacts {
            elapsed_ms: elapsed_ms.and_then(culprit_core::plan_facts::nonnegative),
            ..Default::default()
        },
        view: None,
        engine: ids::MYSQL,
        kind: PlanKind::Actual,
        statement: statement.map(str::to_string),
        total_cost: root.subtree_cost,
        root,
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props,
        raw: Some(tree.into()),
        insights: None,
    })?;
    plan.compute_self_costs();
    Ok(plan)
}

fn build(
    lines: &[Line<'_>],
    index: &mut usize,
    context: &Context,
    next_id: &mut u32,
    depth: usize,
) -> Result<(PlanNode, usize)> {
    let line = &lines[*index];
    *index += 1;
    let mut node = node_from(line.text, context, *next_id);
    *next_id += 1;
    let mut deepest = depth;
    while *index < lines.len() && lines[*index].depth > line.depth {
        if depth == culprit_core::MAX_PLAN_DEPTH {
            return Err(culprit_core::plan::too_deep());
        }
        let (child, child_depth) = build(lines, index, context, next_id, depth + 1)?;
        deepest = deepest.max(child_depth);
        node.children.push(child);
    }
    // MySQL puts the WHERE condition in a Filter above the scan or seek; checks look for it on the node itself.
    if node.op == "Filter"
        && let [child] = node.children.as_mut_slice()
        && matches!(child.kind, NodeKind::Scan | NodeKind::Seek)
        && child.predicate.is_none()
    {
        child.predicate = node.predicate.clone();
        if let (Some(read), Some(kept)) = (child.act_rows, node.act_rows)
            && read >= 1_000.0
            && read >= 10.0 * kept.max(1.0)
        {
            child.warnings.push(PlanWarning::ResidualPredicate);
        }
    }
    Ok((node, deepest))
}

fn blank(id: u32, op: &str, kind: NodeKind) -> PlanNode {
    PlanNode {
        names: Default::default(),
        facts: Default::default(),
        id,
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
    }
}

fn operator_text(text: &str) -> (&str, &str) {
    let (head, stats) = match text.find("  (") {
        Some(at) => (&text[..at], &text[at..]),
        None => (text, ""),
    };
    (head, stats)
}

fn node_from(text: &str, context: &Context, id: u32) -> PlanNode {
    let (head, stats) = operator_text(text);
    let (op, rest) = split_op(head);
    let mut node = blank(id, &op, kind_of(&op));
    node.props.insert("line".into(), head.to_string());
    if node.kind == NodeKind::Join {
        node.facts_mut().join_kind = join_kind(&op);
    }
    // These describe the native TREE plan strategy independently of disk work.
    node.facts_mut().temporary_table = match op.as_str() {
        "Aggregate using temporary table" => Some(PlanTemporaryTableUse::Grouping),
        "Temporary table with deduplication" => Some(PlanTemporaryTableUse::DuplicateRemoval),
        value if value.starts_with("Materialize") => Some(PlanTemporaryTableUse::Materialization),
        value if value.starts_with("Temporary table") => Some(PlanTemporaryTableUse::Unknown),
        _ => None,
    };
    if node.kind == NodeKind::Sort {
        node.facts_mut().filesort = Some(true);
    }

    match op.as_str() {
        "Filter" => node.predicate = rest.map(|r| unquote(r.trim_start_matches(": ").trim())),
        "Sort" | "Group aggregate" | "Limit" | "Aggregate" | "Stream results" => {
            node.detail = rest.map(|r| r.trim_start_matches(": ").trim().to_string()).filter(|d| !d.is_empty())
        }
        _ => {}
    }
    if let Some(rest) = rest
        && let Some(on) = rest.strip_prefix(" on ")
    {
        tree_access(&mut node, on, context);
    }

    for group in stats.split(") (").map(|g| g.trim().trim_start_matches('(').trim_end_matches(')')) {
        let fields = fields(group);
        if group.starts_with("cost=") || group.starts_with("rows=") {
            node.subtree_cost = fields.get("cost").copied().unwrap_or(0.0);
            node.est_rows = fields.get("rows").copied().unwrap_or(0.0);
        } else if group.starts_with("actual time=") {
            let loops = fields.get("loops").copied().unwrap_or(1.0).max(1.0);
            node.act_executions = Some(loops);
            node.est_executions = loops;
            node.act_rows = fields.get("rows").map(|r| r * loops);
            node.act_time_ms = fields.get("time_end").map(|t| t * loops);
        } else if group.contains("never executed") {
            node.act_executions = Some(0.0);
            node.act_rows = Some(0.0);
        }
    }
    node
}

/// "Table scan on o" → ("Table scan", Some(" on o")); "Filter: (x = 1)" → ("Filter", Some(": (x = 1)")).
fn split_op(head: &str) -> (String, Option<&str>) {
    if let Some(at) = head.find(':') {
        let op = &head[..at];
        if !op.contains(" on ") {
            return (op.trim().to_string(), Some(&head[at..]));
        }
    }
    match head.find(" on ") {
        Some(at) => (head[..at].trim().to_string(), Some(&head[at..])),
        None => (head.trim().to_string(), None),
    }
}

fn tree_access(node: &mut PlanNode, on: &str, context: &Context) {
    // The target may be a quoted atom with whitespace. A bare tag like <temporary> is display-only.
    let Some((schema, table, tail)) = relation_prefix(on) else { return };
    if !tail.is_empty() && !tail.starts_with(char::is_whitespace) {
        return;
    }
    let (index, condition) = tail
        .trim_start()
        .strip_prefix("using ")
        .and_then(|using| {
            let (name, condition) = identifier_prefix(using)?;
            Some((Some(name), Some(condition.trim()).filter(|s| !s.is_empty())))
        })
        .unwrap_or_default();
    if let Some(schema) = schema {
        node.object = Some(format!("{schema}.{table}"));
        node.names.relation = relation(Some(&schema), &table);
        node.names.index = index.as_deref().and_then(|name| culprit_core::SqlIdent::new(name).ok());
        node.index = index;
    } else {
        context.table(node, &table, index);
    }
    node.seek_predicate = condition.map(|c| unquote(c.trim_start_matches("over ")));
}

/// Version 2 supplies catalog components separately from the TREE operation's display name.
pub(crate) fn apply_v2_names(json: &serde_json::Value, node: &mut PlanNode) {
    if let Some(table) = json.get("table_name").and_then(serde_json::Value::as_str) {
        let schema = json.get("schema_name").and_then(serde_json::Value::as_str);
        node.object = Some(schema.map_or_else(|| table.to_owned(), |schema| format!("{schema}.{table}")));
        node.names.relation = if json.get("schema_name").is_none_or(serde_json::Value::is_null) || schema.is_some() {
            relation(schema, table)
        } else {
            None
        };
    }
    if let Some(index) = json.get("index_name").and_then(serde_json::Value::as_str) {
        node.index = Some(index.to_owned());
        node.names.index = culprit_core::SqlIdent::new(index).ok();
    }
    let inputs = json.get("inputs").and_then(serde_json::Value::as_array).map(Vec::as_slice).unwrap_or_default();
    if inputs.len() == node.children.len() {
        for (input, child) in inputs.iter().zip(&mut node.children) {
            apply_v2_names(input, child);
        }
    }
}

fn join_kind(op: &str) -> Option<PlanJoinKind> {
    let lower = op.to_ascii_lowercase();
    let mut words = lower.split_ascii_whitespace();
    let kind = match words.next()? {
        "nested" if words.next() == Some("loop") => words.next()?,
        "hash" => words.next()?,
        _ => return None,
    };
    match kind {
        "semijoin" => Some(PlanJoinKind::Semi),
        "antijoin" => Some(PlanJoinKind::Anti),
        _ => None,
    }
}

/// `cost=50352 rows=4973` or `actual time=0.9..179 rows=12 loops=1` as named numbers (`time` is split into start/end).
fn fields(group: &str) -> HashMap<&'static str, f64> {
    let mut out = HashMap::new();
    let group = group.trim_start_matches("actual ");
    for part in group.split_whitespace() {
        let Some((key, value)) = part.split_once('=') else { continue };
        match key {
            "cost" => insert(&mut out, "cost", value),
            "rows" => insert(&mut out, "rows", value),
            "loops" => insert(&mut out, "loops", value),
            "time" => {
                if let Some((start, end)) = value.split_once("..") {
                    insert(&mut out, "time_start", start);
                    insert(&mut out, "time_end", end);
                }
            }
            _ => {}
        }
    }
    out
}

fn insert(map: &mut HashMap<&'static str, f64>, key: &'static str, value: &str) {
    if let Ok(v) = value.trim_end_matches(',').parse::<f64>() {
        map.insert(key, v);
    }
}

fn kind_of(op: &str) -> NodeKind {
    let lower = op.to_ascii_lowercase();
    match lower.as_str() {
        "table scan" | "index scan" | "covering index scan" | "full-text index search" => NodeKind::Scan,
        l if l.contains("index lookup") || l.contains("index range scan") || l.contains("index skip scan") => {
            NodeKind::Seek
        }
        "constant row from" | "rows fetched before execution" => NodeKind::Seek,
        l if l.contains("join") || l.starts_with("nested loop") => NodeKind::Join,
        l if l.starts_with("sort") => NodeKind::Sort,
        l if l.contains("aggregate") || l.starts_with("group") || l.contains("deduplicate") => NodeKind::Aggregate,
        l if l.starts_with("materialize") || l.starts_with("temporary table") || l.starts_with("stream results") => {
            NodeKind::Spool
        }
        _ => NodeKind::Other,
    }
}

/// Lines without a cost (Limit, Stream results) cost what their children cost.
fn fill_missing_costs(node: &mut PlanNode) {
    node.children.iter_mut().for_each(fill_missing_costs);
    let children: f64 = node.children.iter().map(|c| c.subtree_cost).sum();
    if node.subtree_cost < children {
        node.subtree_cost = children;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_forest_counts_its_query_root_once() {
        let branch = (1..culprit_core::MAX_PLAN_DEPTH)
            .map(|level| format!("{}-> Sort", " ".repeat(4 * level)))
            .collect::<Vec<_>>()
            .join("\n");
        let first = format!("-> Sort\n{branch}");
        for tree in [format!("{first}\n-> Sort"), format!("-> Sort\n{first}")] {
            assert_eq!(
                parse(&tree, None, None).map(|p| p.depth()).unwrap_err().message,
                culprit_core::plan::too_deep().message
            );
        }
        let query = format!("-> Query\n{branch}\n-> Sort");
        assert_eq!(parse(&query, None, None).unwrap().depth(), culprit_core::MAX_PLAN_DEPTH);
    }

    #[test]
    fn a_synthetic_root_keeps_measured_duration_without_display_properties() {
        let tree = "-> Table scan on orders  (cost=10 rows=100) (actual time=0.01..0.04 rows=100 loops=1)\n-> Table scan on items  (cost=20 rows=200) (actual time=0.02..0.08 rows=200 loops=1)";
        let mut plan = parse(tree, None, Some("shop")).unwrap();
        assert_eq!(plan.root.op, "Query");
        assert_eq!(plan.root.act_time_ms, None);
        plan.edit_portable(|plan| {
            plan.props.clear();
            Ok(())
        })
        .unwrap();
        let actual = culprit_core::actual::actual_summary_in(crate::fixture_plan(&plan)).unwrap();
        assert_eq!(actual.elapsed_ms, Some(0.08));
        assert_eq!(actual.cpu_ms, None);
    }

    const TREE: &str = "-> Sort: o.total DESC  (cost=50352 rows=4973) (actual time=180..181 rows=12 loops=1)
    -> Filter: (o.promo_code = 'SPRING')  (cost=50352 rows=4973) (actual time=0.9..179 rows=12 loops=1)
        -> Table scan on o  (cost=50352 rows=497280) (actual time=0.07..141 rows=500000 loops=1)
";

    const LOOKUP: &str = "-> Nested loop inner join  (cost=12.5 rows=10) (actual time=0.1..0.4 rows=12 loops=1)
    -> Single-row index lookup on c using PRIMARY (id=7)  (cost=0.35 rows=1) (actual time=0.02..0.02 rows=1 loops=1)
    -> Index lookup on orders using fk_orders_customer (customer_id=7)  (cost=12.1 rows=10) (actual time=0.05..0.3 rows=12 loops=1)
";

    #[test]
    fn parses_measured_scan_under_filter() {
        let sql = "SELECT o.id FROM orders o WHERE o.promo_code = 'SPRING' ORDER BY o.total DESC";
        let plan = parse(TREE, Some(sql), Some("shop")).unwrap();
        assert_eq!(plan.kind, PlanKind::Actual);
        assert_eq!(plan.root.op, "Sort");
        assert_eq!(plan.root.detail.as_deref(), Some("o.total DESC"));
        let filter = &plan.root.children[0];
        assert_eq!(filter.op, "Filter");
        let scan = &filter.children[0];
        assert_eq!(scan.kind, NodeKind::Scan);
        assert_eq!(scan.object.as_deref(), Some("shop.orders"));
        assert_eq!(scan.predicate.as_deref(), Some("(o.promo_code = 'SPRING')"));
        assert_eq!(scan.act_rows, Some(500_000.0));
        assert_eq!(scan.act_time_ms, Some(141.0));
        assert!(scan.warnings.contains(&PlanWarning::ResidualPredicate));
    }

    #[test]
    fn misestimates_are_per_loop_and_need_a_run() {
        let tree = "-> Limit: 20 row(s)  (cost=20000 rows=20) (actual time=0.1..0.5 rows=20 loops=1)
    -> Nested loop inner join  (cost=20000 rows=200000) (actual time=0.1..0.5 rows=20 loops=1)
        -> Covering index scan on c using ix_customers_region  (cost=20000 rows=200000) (actual time=0.1..0.2 rows=20 loops=1)
        -> Index lookup on o using fk_orders_customer (customer_id=c.id)  (cost=0.6 rows=2.5) (actual time=0.01..0.01 rows=2.5 loops=20)
            -> Filter: (o.status = 'x')  (cost=0.6 rows=900) (never executed)
";
        let plan = parse(tree, None, Some("shop")).unwrap();
        // The scan stopped because the Limit had its 20 rows; the lookup returned 2.5 a loop, as expected per loop.
        assert!(plan.nodes().iter().all(|n| !n.warnings.contains(&PlanWarning::Misestimate)), "{:?}", plan.root);
        assert_eq!(plan.root.children[0].children[0].kind, NodeKind::Scan, "a covering index scan reads it all");
    }

    #[test]
    fn v2_structured_names_override_the_operations_display_target() {
        let mut plan = parse("-> Table scan on a", None, None).unwrap();
        let data =
            serde_json::json!({"table_name":"orders.on hold","schema_name":"online.store","index_name":"ix.with.dot"});
        plan.edit_portable(|plan| {
            apply_v2_names(&data, &mut plan.root);
            Ok(())
        })
        .unwrap();
        let names = &plan.root.names;
        let table = names.relation.as_ref().unwrap();
        assert_eq!(table.relation.as_str(), "orders.on hold");
        assert_eq!(table.schema.as_ref().unwrap().as_str(), "online.store");
        assert_eq!(names.index.as_ref().unwrap().as_str(), "ix.with.dot");
    }

    #[test]
    fn known_join_operators_keep_typed_semantics_and_quoted_tree_names() {
        for (operator, kind) in [("Nested loop semijoin", PlanJoinKind::Semi), ("Hash antijoin", PlanJoinKind::Anti)] {
            let tree = format!(
                "-> {operator}\n    -> Index lookup on `sales.on hold`.`orders``queue` using `key using time` (created=1)"
            );
            let plan = parse(&tree, None, Some("default")).unwrap();
            assert_eq!(plan.root.facts().join_kind, Some(kind));
            let names = &plan.root.children[0].names;
            let table = names.relation.as_ref().unwrap();
            assert_eq!(table.schema.as_ref().unwrap().as_str(), "sales.on hold");
            assert_eq!(table.relation.as_str(), "orders`queue");
            assert_eq!(names.index.as_ref().unwrap().as_str(), "key using time");
        }
    }

    #[test]
    fn parses_index_lookups() {
        let sql = "SELECT * FROM customers c JOIN orders ON orders.customer_id = c.id WHERE c.id = 7";
        let plan = parse(LOOKUP, Some(sql), Some("shop")).unwrap();
        assert_eq!(plan.root.kind, NodeKind::Join);
        let first = &plan.root.children[0];
        assert_eq!(first.kind, NodeKind::Seek);
        assert_eq!(first.object.as_deref(), Some("shop.customers"));
        assert_eq!(first.index.as_deref(), Some("PRIMARY"));
        assert_eq!(first.seek_predicate.as_deref(), Some("(id=7)"));
        let second = &plan.root.children[1];
        assert_eq!(second.index.as_deref(), Some("fk_orders_customer"));
        assert_eq!(second.act_rows, Some(12.0));
    }
}
