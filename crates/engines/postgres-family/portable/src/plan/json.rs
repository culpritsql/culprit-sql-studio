//! Decode the PostgreSQL-family JSON tree after format and owner selection.

use culprit_model::plan::{
    NodeKind, NodeRuntime, PlanBitmapOperation, PlanFacts, PlanJoinKind, PlanKind, PlanNode, PlanNodeFacts,
    PlanNodeNames, PlanRelationName, PlanWarning, PortablePlan, SqlIdent, TriggerTiming,
};
use culprit_model::plan_facts::{PlanParentRelationship, count, nonnegative, whole};
use culprit_model::{EngineId, Error, Result, t};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Fields mapped onto `PlanNode` directly, or too bulky to keep as properties.
const CONSUMED: &[&str] = &[
    "Plans",
    "Node Type",
    "Relation Name",
    "Schema",
    "Index Name",
    "Plan Rows",
    "Actual Rows",
    "Actual Loops",
    "Actual Total Time",
    "Total Cost",
    "Output",
];

/// Shared JSON tree for PostgreSQL and YSQL. YSQL overlays storage facts before pairing the plan.
pub fn from_value(
    value: &Value,
    engine: EngineId,
    kind: PlanKind,
    statement: Option<&str>,
    raw: Option<&str>,
) -> Result<PortablePlan> {
    // Import preflight applies the stricter operator limit. Live plans have a
    // separate saved budget and still pass the bounded JSON value check here.
    super::require_decoded_value_depth(value)?;
    let top = match value {
        Value::Array(items) => items.first(),
        Value::Object(_) => Some(value),
        _ => None,
    }
    .and_then(Value::as_object)
    .ok_or_else(|| Error::internal(t!("provider.postgres.plan.empty")))?;
    let root = top
        .get("Plan")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::internal(t!("provider.postgres.plan.no_root")))?;

    let mut next_id = 0;
    let (root, _) = node(root, &mut next_id, 1.0, None, None);
    let mut props = BTreeMap::new();
    for (key, value) in top {
        if key == "Plan" {
            continue;
        }
        if let Some(text) = prop_text(value) {
            props.insert(key.clone(), text);
        }
    }
    // The same names every engine uses for the statement's own timing.
    if let Some(ms) = number(top, "Execution Time") {
        props.insert("ElapsedMs".into(), ms.to_string());
    }
    if let Some(ms) = number(top, "Planning Time") {
        props.insert("PlanningMs".into(), ms.to_string());
    }
    Ok(PortablePlan {
        facts: statement_facts(top),
        view: None,
        engine,
        kind,
        statement: statement.map(str::to_string),
        total_cost: root.subtree_cost,
        root,
        warnings: Vec::new(),
        index_hints: Vec::new(),
        props,
        raw: raw.map(Into::into),
        insights: None,
    })
}

/// Buffer counts (with BUFFERS), temp-file spills and per-worker rows. Postgres reports buffers including the operator's
/// inputs; Culprit keeps each operator's own share so they add up across the plan.
fn statement_facts(top: &Map<String, Value>) -> PlanFacts {
    PlanFacts {
        query_identifier: top.get("Query Identifier").and_then(prop_text),
        elapsed_ms: number(top, "Execution Time").and_then(nonnegative),
        planning_ms: number(top, "Planning Time").and_then(nonnegative),
        estimated_cost_unavailable: top
            .get("Plan")
            .and_then(Value::as_object)
            .is_none_or(|plan| number(plan, "Total Cost").is_none()),
        jit_time_ms: top
            .get("JIT")
            .and_then(|v| v.pointer("/Timing/Total"))
            .and_then(Value::as_f64)
            .and_then(nonnegative),
        trigger_timings: top
            .get("Triggers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| {
                Some(TriggerTiming {
                    name: v.get("Trigger Name").and_then(Value::as_str).unwrap_or("Trigger").into(),
                    relation: v.get("Relation").and_then(Value::as_str).map(str::to_string),
                    time_ms: v.get("Time").and_then(Value::as_f64).and_then(nonnegative)?,
                    calls: v.get("Calls").and_then(Value::as_f64).and_then(whole),
                })
            })
            .collect(),
        ..Default::default()
    }
}

fn runtime(map: &Map<String, Value>) -> Option<NodeRuntime> {
    let blocks = |m: &Map<String, Value>, keys: &[&str]| -> Option<f64> {
        let values: Vec<f64> = keys.iter().filter_map(|k| number(m, k)).collect();
        (!values.is_empty()).then(|| values.iter().sum())
    };
    const LOGICAL: &[&str] = &["Shared Hit Blocks", "Shared Read Blocks", "Local Hit Blocks", "Local Read Blocks"];
    const PHYSICAL: &[&str] = &["Shared Read Blocks", "Local Read Blocks"];
    const TEMP: &[&str] = &["Temp Written Blocks"];
    let children: Vec<&Map<String, Value>> = map
        .get("Plans")
        .and_then(Value::as_array)
        .map(|p| p.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default();
    let own = |keys: &[&str]| {
        blocks(map, keys).map(|total| (total - children.iter().filter_map(|c| blocks(c, keys)).sum::<f64>()).max(0.0))
    };
    let thread_rows: Vec<f64> = map
        .get("Workers")
        .and_then(Value::as_array)
        .map(|workers| {
            workers
                .iter()
                .filter_map(Value::as_object)
                .filter_map(|w| number(w, "Actual Rows").map(|r| r * number(w, "Actual Loops").unwrap_or(1.0).max(1.0)))
                .collect()
        })
        .unwrap_or_default();
    let runtime = NodeRuntime {
        cpu_ms: None,
        logical_reads: own(LOGICAL),
        physical_reads: own(PHYSICAL),
        thread_rows: if thread_rows.len() >= 2 { thread_rows } else { Vec::new() },
        spill_pages: own(TEMP).filter(|p| *p > 0.0),
    };
    (!runtime.is_empty()).then_some(runtime)
}

/// PostgreSQL's share of a partial plan's rows each process is expected to handle: the workers planned, plus what the
/// leader contributes while it also gathers (`get_parallel_divisor`: 30% less per worker, none from four workers on).
fn parallel_divisor(workers: f64) -> f64 {
    let leader = 1.0 - 0.3 * workers;
    workers + if leader > 0.0 { leader } else { 0.0 }
}

/// A bitmap heap reads one outer bitmap. Unions and intersections pass its
/// relation to their members. Subplans have their own independent inputs.
#[derive(Clone, Copy)]
enum BitmapInput<'a> {
    Outer(&'a PlanRelationName),
    Member(&'a PlanRelationName),
}

impl<'a> BitmapInput<'a> {
    fn outer(parent: &Map<String, Value>, names: &'a PlanNodeNames) -> Option<Self> {
        let heap = names.relation.as_ref()?;
        if parent.contains_key("Schema") && heap.schema.is_none() {
            return None;
        }
        let mut inputs = parent.get("Plans")?.as_array()?.iter().filter(|child| {
            !matches!(child.get("Parent Relationship").and_then(Value::as_str), Some("SubPlan" | "InitPlan"))
        });
        inputs.next()?;
        inputs.next().is_none().then_some(Self::Outer(heap))
    }

    fn relation(self, child: &Map<String, Value>) -> Option<&'a PlanRelationName> {
        let (expected, heap) = match self {
            Self::Outer(heap) => ("Outer", heap),
            Self::Member(heap) => ("Member", heap),
        };
        // Text EXPLAIN omits ordinary input roles. Never fill gaps in an
        // explicitly supplied binding, even when it failed identifier validation.
        if child.get("Parent Relationship").is_some_and(|role| role.as_str() != Some(expected))
            || ["Subplan Name", "Relation Name", "Schema", "Alias"].iter().any(|key| child.contains_key(*key))
        {
            return None;
        }
        Some(heap)
    }
}

/// `parallelism`: how many processes share the loops of this node (the workers a Gather launched plus the leader), so
/// loops that ran side by side don't add up to more time than the query took. `divisor`: below a Gather, the
/// [`parallel_divisor`] of its planned workers. Returns the node and whether it is partial: one process's share of a
/// parallel scan (a parallel-aware node, or one fed by a partial outer input), whose `Plan Rows` PostgreSQL gives per
/// process. An estimated plan's partial nodes are scaled to all processes, like every other row count Culprit shows;
/// an analyzed plan's runs (`Actual Loops`, one per process) do that already.
fn node(
    map: &Map<String, Value>,
    next_id: &mut u32,
    parallelism: f64,
    divisor: Option<f64>,
    bitmap: Option<BitmapInput<'_>>,
) -> (PlanNode, bool) {
    let id = *next_id;
    *next_id += 1;
    let native_type = map.get("Node Type").and_then(Value::as_str);
    let bitmap_operation = match native_type {
        Some("BitmapAnd") => Some(PlanBitmapOperation::And),
        Some("BitmapOr") => Some(PlanBitmapOperation::Or),
        _ => None,
    };
    let mut names = names(map);
    let inherited = bitmap.and_then(|edge| edge.relation(map));
    if native_type == Some("Bitmap Index Scan")
        && names.index.is_some()
        && let Some(heap) = inherited
    {
        names.relation = Some(heap.clone());
    }
    let bitmap_input = if native_type == Some("Bitmap Heap Scan") {
        BitmapInput::outer(map, &names)
    } else if bitmap_operation.is_some() && !map.contains_key("Index Name") {
        inherited.map(BitmapInput::Member)
    } else {
        None
    };
    let op = text(map, "Node Type").unwrap_or_else(|| "Unknown".to_string());
    let loops = number(map, "Actual Loops");
    let analyzed = loops.is_some();
    let loops_or_one = loops.unwrap_or(1.0).max(1.0);
    // Rows per loop are averaged and rounded by PostgreSQL; the total is a whole number of rows.
    let act_rows = number(map, "Actual Rows").map(|r| (r * loops_or_one).round());
    let rows_removed_by_filter = number(map, "Rows Removed by Filter").and_then(nonnegative);
    let rows_removed_by_recheck = number(map, "Rows Removed by Index Recheck").and_then(nonnegative);
    let removed = match (rows_removed_by_filter, rows_removed_by_recheck) {
        (Some(f), Some(r)) => Some(f + r),
        (f, r) => f.or(r),
    }
    .and_then(|rows| nonnegative(rows * loops_or_one));

    let object = text(map, "Relation Name").map(|relation| match text(map, "Schema") {
        Some(schema) => format!("{schema}.{relation}"),
        None => relation,
    });
    let seek_predicate = text(map, "Index Cond").or_else(|| text(map, "Recheck Cond"));
    let predicate = ["Filter", "Join Filter", "Hash Cond", "Merge Cond"].iter().find_map(|key| text(map, key));

    // Buffer counters include the node's children, so only temp blocks this node wrote itself count as its spill.
    let child_temp: f64 = map
        .get("Plans")
        .and_then(Value::as_array)
        .map(|plans| plans.iter().filter_map(|p| p.get("Temp Written Blocks").and_then(Value::as_f64)).sum())
        .unwrap_or(0.0);
    let own_temp = number(map, "Temp Written Blocks").map(|b| b - child_temp).unwrap_or(0.0);
    let mut warnings = Vec::new();
    if text(map, "Sort Space Type").as_deref() == Some("Disk")
        || number(map, "Hash Batches").is_some_and(|b| b > 1.0)
        || number(map, "Original Hash Batches").is_some_and(|b| b > 1.0)
        || number(map, "HashAgg Batches").is_some_and(|b| b > 1.0)
        || own_temp > 0.0 && matches!(op.as_str(), "Sort" | "Hash" | "Incremental Sort" | "Aggregate")
    {
        warnings.push(PlanWarning::Spill);
    }
    if let (Some(returned), Some(removed)) = (act_rows, removed)
        && removed >= 1_000.0
        && removed >= 10.0 * returned.max(1.0)
    {
        warnings.push(PlanWarning::ResidualPredicate);
    }

    let mut props = BTreeMap::new();
    for (key, value) in map {
        if CONSUMED.contains(&key.as_str()) {
            continue;
        }
        if let Some(text) = prop_text(value) {
            props.insert(key.clone(), text);
        }
    }

    let gather = matches!(op.as_str(), "Gather" | "Gather Merge");
    // Below a Gather, its workers and the leader each run the subtree at the same time.
    let below = if gather {
        1.0 + number(map, "Workers Launched").or(number(map, "Workers Planned")).unwrap_or(0.0)
    } else {
        parallelism
    };
    let children_divisor = if gather { number(map, "Workers Planned").map(parallel_divisor) } else { divisor };
    let mut children = Vec::new();
    let mut outer_partial = None;
    for child in map.get("Plans").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_object) {
        let (built, partial) = node(child, next_id, below, children_divisor, bitmap_input);
        // The outer input decides: a join's first input, an aggregate's only one; a SubPlan or InitPlan doesn't.
        let side = child.get("Parent Relationship").and_then(Value::as_str);
        if outer_partial.is_none() && !matches!(side, Some("SubPlan" | "InitPlan")) {
            outer_partial = Some(partial);
        }
        children.push(built);
    }
    // A Gather's output is whole again.
    let partial = !gather
        && divisor.is_some()
        && (map.get("Parallel Aware").and_then(Value::as_bool) == Some(true) || outer_partial == Some(true));
    let plan_rows = number(map, "Plan Rows");
    let est_rows = plan_rows.map(|rows| match divisor {
        Some(d) if partial && !analyzed => rows * d,
        _ => rows,
    });

    if let Some(rows) = plan_rows.filter(|_| partial && !analyzed) {
        props.insert("Plan Rows per process".into(), rows.to_string());
    }
    let total_cost = number(map, "Total Cost").unwrap_or(0.0);
    if op == "Nested Loop" {
        repeat_inner_side(&mut children, total_cost);
    }
    let join_kind = map.get("Join Type").and_then(Value::as_str).and_then(|kind| match kind {
        "Inner" => Some(PlanJoinKind::Inner),
        "Left" => Some(PlanJoinKind::Left),
        "Right" => Some(PlanJoinKind::Right),
        "Full" => Some(PlanJoinKind::Full),
        "Semi" => Some(PlanJoinKind::Semi),
        "Anti" => Some(PlanJoinKind::Anti),
        _ => None,
    });
    let mut result = PlanNode {
        facts: PlanNodeFacts {
            locks_rows: (native_type == Some("LockRows")).then_some(true),
            join_kind,
            inner_join: join_kind.map(|kind| kind == PlanJoinKind::Inner),
            bitmap_operation,
            estimated_row_bytes: number(map, "Plan Width").and_then(nonnegative),
            join_filter: text(map, "Join Filter"),
            conditions: ["Filter", "Join Filter", "Index Cond", "Recheck Cond", "Hash Cond", "Merge Cond"]
                .iter()
                .filter_map(|k| text(map, k))
                .collect(),
            table_alias: text(map, "Alias"),
            subplan_name: text(map, "Subplan Name"),
            aggregate_strategy: text(map, "Strategy"),
            parent_relationship: text(map, "Parent Relationship").as_deref().map(PlanParentRelationship::from_source),
            estimated_rows_per_process: plan_rows.filter(|_| partial && !analyzed).and_then(nonnegative),
            disk_usage_kb: number(map, "Disk Usage").and_then(nonnegative),
            sort_space_kb: number(map, "Sort Space Used").and_then(nonnegative),
            hash_batches: number(map, "Hash Batches").and_then(count),
            hash_aggregate_batches: number(map, "HashAgg Batches").and_then(count),
            heap_fetches: number(map, "Heap Fetches").filter(|_| op == "Index Only Scan").and_then(nonnegative),
            lossy_heap_blocks: number(map, "Lossy Heap Blocks").and_then(nonnegative),
            exact_heap_blocks: number(map, "Exact Heap Blocks").and_then(nonnegative),
            rows_removed_by_filter,
            rows_removed_by_recheck,
            io_read_ms: number(map, "I/O Read Time").and_then(nonnegative),
            io_write_ms: number(map, "I/O Write Time").and_then(nonnegative),
            wal_bytes: number(map, "WAL Bytes").and_then(whole),
            workers_planned: number(map, "Workers Planned").and_then(count),
            workers_launched: number(map, "Workers Launched").and_then(count),
            sort_on_disk: text(map, "Sort Space Type").and_then(|s| match s.as_str() {
                "Disk" => Some(true),
                "Memory" => Some(false),
                _ => None,
            }),
            ..Default::default()
        },
        id,
        names,
        kind: kind_of(&op),
        detail: detail(map),
        op,
        object,
        index: text(map, "Index Name"),
        seek_predicate,
        predicate,
        est_rows: 0.0,
        est_executions: if analyzed { loops_or_one } else { 1.0 },
        act_rows,
        act_executions: loops,
        rows_read: act_rows.zip(removed).and_then(|(returned, removed)| nonnegative(returned + removed)),
        table_rows: None,
        subtree_cost: total_cost,
        self_cost: 0.0,
        act_time_ms: number(map, "Actual Total Time").map(|t| t * (loops_or_one / parallelism).max(1.0)),
        runtime: runtime(map),
        warnings,
        props,
        children,
    };
    result.set_stated_rows(est_rows);
    (result, partial)
}

/// A Nested Loop runs its inner side once for each row its outer side returns, and PostgreSQL gives that side's `Plan
/// Rows` and `Total Cost` for one run. Count the runs on the inner side's operators (an analyzed plan has them already,
/// as loops) and its cost over all of them, so the loop's own cost is the joining, not its lookups run again and again,
/// and a lookup run ten times isn't one run at a tenth of its cost. The cost is the planner's: over the runs it planned
/// (per process below a Gather, like the costs themselves), and never more than the loop's total leaves after its outer
/// side (a semi or unique join stops at the first match and is costed for less).
fn repeat_inner_side(children: &mut [PlanNode], loop_cost: f64) {
    // Its two inputs, outer first; its other children are InitPlans and SubPlans (text EXPLAIN names only those).
    let mut inputs = children.iter_mut().filter(|c| {
        c.facts()
            .parent_relationship
            .as_ref()
            .is_none_or(|r| matches!(r, PlanParentRelationship::Outer | PlanParentRelationship::Inner))
    });
    let (Some(outer), Some(inner)) = (inputs.next(), inputs.next()) else { return };
    let runs = outer.est_rows.max(1.0);
    let planned = outer.facts().estimated_rows_per_process.unwrap_or(outer.est_rows);
    let left = loop_cost - outer.subtree_cost;
    let cost_runs = if inner.subtree_cost > 0.0 { planned.min(left / inner.subtree_cost).max(1.0) } else { 1.0 };
    repeat(inner, runs, cost_runs);
}

/// Run `node` and what it reads `runs` times, costed for `cost_runs`. A Materialize or a Memoize replays the rows its
/// input returned: it runs each time, its input once (or once per new key, which the plan doesn't say), and replaying
/// costs little. An InitPlan (a CTE among them) runs once for the whole statement.
fn repeat(node: &mut PlanNode, runs: f64, cost_runs: f64) {
    if node.act_executions.is_none() {
        node.est_executions *= runs;
    }
    if matches!(node.op.as_str(), "Materialize" | "Memoize") {
        return;
    }
    node.subtree_cost *= cost_runs;
    for child in node.children.iter_mut() {
        if child
            .facts()
            .parent_relationship
            .as_ref()
            .is_none_or(|r| !matches!(r, PlanParentRelationship::InitPlan | PlanParentRelationship::Cte))
        {
            repeat(child, runs, cost_runs);
        }
    }
}

fn kind_of(op: &str) -> NodeKind {
    match op {
        "Seq Scan"
        | "Sample Scan"
        | "Tid Scan"
        | "Tid Range Scan"
        | "Function Scan"
        | "Table Function Scan"
        | "Values Scan"
        | "CTE Scan"
        | "Named Tuplestore Scan"
        | "WorkTable Scan"
        | "Subquery Scan"
        | "Foreign Scan"
        | "Custom Scan" => NodeKind::Scan,
        "Index Scan" | "Index Only Scan" | "Bitmap Index Scan" => NodeKind::Seek,
        "Bitmap Heap Scan" => NodeKind::Lookup,
        "Nested Loop" | "Hash Join" | "Merge Join" => NodeKind::Join,
        "Sort" | "Incremental Sort" => NodeKind::Sort,
        "Aggregate" | "Group" | "WindowAgg" | "Unique" | "SetOp" => NodeKind::Aggregate,
        "Materialize" | "Memoize" => NodeKind::Spool,
        "Gather" | "Gather Merge" => NodeKind::Parallelism,
        "ModifyTable" => NodeKind::Modify,
        "Result" | "ProjectSet" => NodeKind::Compute,
        _ => NodeKind::Other,
    }
}

fn detail(map: &Map<String, Value>) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(operation) = text(map, "Operation") {
        parts.push(operation);
    }
    if let Some(join) = text(map, "Join Type") {
        parts.push(format!("{join} join"));
    }
    if let Some(strategy) = text(map, "Strategy").filter(|s| s != "Plain") {
        parts.push(strategy);
    }
    if map.get("Parallel Aware").and_then(Value::as_bool) == Some(true) {
        parts.push("Parallel".to_string());
    }
    if text(map, "Scan Direction").as_deref() == Some("Backward") {
        parts.push("Backward".to_string());
    }
    for key in ["Sort Key", "Group Key", "Presorted Key"] {
        if let Some(keys) = text(map, key) {
            parts.push(format!("{}: {keys}", key.to_lowercase()));
        }
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

fn text(map: &Map<String, Value>, key: &str) -> Option<String> {
    prop_text(map.get(key)?).filter(|s| !s.is_empty())
}

// EXPLAIN JSON has already decoded these components. A dot or quote in a field is part of the name.
fn names(map: &Map<String, Value>) -> PlanNodeNames {
    let ident = |key| map.get(key).and_then(Value::as_str).and_then(|name| SqlIdent::new(name).ok());
    let relation = ident("Relation Name").and_then(|relation| {
        let schema = if map.get("Schema").is_none_or(Value::is_null) { None } else { Some(ident("Schema")?) };
        Some(PlanRelationName { catalog: None, schema, relation })
    });
    PlanNodeNames { relation, index: ident("Index Name"), alias: ident("Alias"), partition_parent: None }
}

fn number(map: &Map<String, Value>, key: &str) -> Option<f64> {
    map.get(key)?.as_f64()
}

fn prop_text(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Array(items) if items.iter().all(|v| !v.is_object() && !v.is_array()) => {
            Some(items.iter().filter_map(prop_text).collect::<Vec<_>>().join(", "))
        }
        other => Some(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn operator(value: Value) -> PlanNode {
        node(value.as_object().unwrap(), &mut 0, 1.0, None, None).0
    }

    #[test]
    fn a_plan_without_costs_has_unknown_estimates() {
        // EXPLAIN (ANALYZE, COSTS OFF)
        let value = json!([{"Plan": {"Node Type": "Seq Scan", "Actual Rows": 5000, "Actual Loops": 1}}]);
        let plan = from_value(&value, EngineId::from_static("postgres"), PlanKind::Actual, None, None).unwrap();
        assert!(plan.facts.estimated_cost_unavailable);
        assert!(plan.root.facts().estimated_rows_unavailable);
        assert_eq!(plan.root.misestimate(), None);

        let stated = operator(json!({"Node Type": "ModifyTable", "Plan Rows": 0}));
        assert!(!stated.facts().estimated_rows_unavailable, "the planner's own zero is an estimate");
    }

    #[test]
    fn only_a_bitmap_index_input_inherits_the_native_heap_relation() {
        let leaf = json!({"Node Type": "Bitmap Index Scan", "Index Name": "ix.orders"});
        for input in [
            leaf.clone(),
            json!({"Node Type": "BitmapAnd", "Parent Relationship": "Outer", "Plans": [
                {"Node Type": "BitmapOr", "Parent Relationship": "Member", "Plans": [leaf]}
            ]}),
        ] {
            let heap = operator(json!({
                "Node Type": "Bitmap Heap Scan", "Relation Name": "eu.orders", "Schema": "sales",
                "Plans": [input]
            }));
            let mut index = &heap;
            while let Some(child) = index.children.first() {
                index = child;
            }
            assert_eq!(index.names.relation, heap.names.relation);
            assert_eq!(index.names.relation.as_ref().unwrap().relation.as_str(), "eu.orders");
            assert_eq!(index.names.index.as_ref().unwrap().as_str(), "ix.orders");
            assert_eq!(index.object, None);
        }
    }

    #[test]
    fn bitmap_heap_selects_its_single_outer_input_among_independent_subplans() {
        let heap = operator(json!({
            "Node Type": "Bitmap Heap Scan", "Relation Name": "orders", "Plans": [
                {"Node Type": "Bitmap Index Scan", "Parent Relationship": "InitPlan", "Index Name": "ix"},
                {"Node Type": "Bitmap Index Scan", "Parent Relationship": "Outer", "Index Name": "ix"}
            ]
        }));
        assert!(heap.children[0].names.relation.is_none());
        assert_eq!(heap.children[1].names.relation, heap.names.relation);
    }

    #[test]
    fn bitmap_relation_does_not_cross_subplans_or_malformed_native_inputs() {
        let leaf = json!({"Node Type": "Bitmap Index Scan", "Index Name": "ix"});
        for invalid in [
            json!({"Node Type": "Index Scan", "Index Name": "ix"}),
            json!({"Node Type": ["Bitmap Index Scan"], "Index Name": "ix"}),
            json!({"Node Type": "Bitmap Index Scan", "Index Name": "ix", "Parent Relationship": "SubPlan"}),
            json!({"Node Type": "Bitmap Index Scan", "Index Name": "ix", "Schema": "other"}),
            json!({"Node Type": "Bitmap Index Scan", "Index Name": "ix", "Relation Name": []}),
            json!({"Node Type": "BitmapAnd", "Parent Relationship": "InitPlan", "Plans": [leaf]}),
            json!({"Node Type": "BitmapOr", "Subplan Name": "SubPlan 1", "Plans": [leaf]}),
            json!({"Node Type": ["BitmapAnd"], "Plans": [leaf]}),
            json!({"Node Type": "Result", "Plans": [leaf]}),
        ] {
            let heap = operator(json!({
                "Node Type": "Bitmap Heap Scan", "Relation Name": "orders", "Plans": [invalid]
            }));
            let mut steps = Vec::new();
            heap.children[0].walk(&mut steps);
            assert!(steps.iter().all(|node| node.names.relation.is_none()), "{invalid}");
        }
        for parent in [
            json!({"Node Type": ["Bitmap Heap Scan"], "Relation Name": "orders", "Plans": [leaf]}),
            json!({"Node Type": "Seq Scan", "Relation Name": "orders", "Plans": [leaf]}),
            json!({"Node Type": "Bitmap Heap Scan", "Relation Name": "orders", "Schema": [], "Plans": [leaf]}),
            json!({"Node Type": "Bitmap Heap Scan", "Relation Name": "orders", "Schema": null, "Plans": [leaf]}),
            json!({"Node Type": "Bitmap Heap Scan", "Relation Name": "orders", "Plans": [leaf, leaf]}),
            json!({"Node Type": "Bitmap Heap Scan", "Plans": [leaf]}),
        ] {
            assert!(operator(parent).children[0].names.relation.is_none());
        }
    }

    #[test]
    fn only_a_native_lock_rows_node_records_locking_work() {
        let locking = operator(json!({"Node Type": "LockRows"}));
        assert_eq!(locking.facts().locks_rows, Some(true));
        for other in [
            json!({"Node Type": ["LockRows"]}),
            json!({"Node Type": "Seq Scan", "Relation Name": "LockRows"}),
            json!({"Node Type": "Result", "Output": ["LockRows"]}),
            json!({"Node Type": "lockrows"}),
        ] {
            assert_eq!(operator(other).facts().locks_rows, None);
        }
    }

    #[test]
    fn operator_measurements_preserve_units_zero_and_per_loop_filter_counts() {
        let scan = operator(json!({
            "Node Type": "Bitmap Heap Scan", "Actual Rows": 4, "Actual Loops": 3,
            "Rows Removed by Filter": 2, "Rows Removed by Index Recheck": 1,
            "I/O Read Time": 0, "I/O Write Time": 1.25, "WAL Bytes": 2560
        }));
        let facts = scan.facts();
        assert_eq!(facts.io_read_ms, Some(0.0));
        assert_eq!(facts.io_write_ms, Some(1.25));
        assert_eq!(facts.wal_bytes, Some(2560.0));
        assert_eq!(facts.rows_removed_by_filter, Some(2.0));
        assert_eq!(facts.rows_removed_by_recheck, Some(1.0));
        assert_eq!(scan.rows_read, Some(21.0));
    }

    #[test]
    fn absent_or_malformed_measurements_do_not_invent_zeroes_or_negative_reads() {
        for value in [
            json!({"Node Type": "Seq Scan", "Actual Rows": 4}),
            json!({
                "Node Type": "Seq Scan", "Actual Rows": 4, "Rows Removed by Filter": -1,
                "Rows Removed by Index Recheck": -2, "I/O Read Time": "1.5",
                "I/O Write Time": -1, "WAL Bytes": 2.5
            }),
        ] {
            let scan = operator(value);
            let facts = scan.facts();
            assert_eq!(facts.io_read_ms, None);
            assert_eq!(facts.io_write_ms, None);
            assert_eq!(facts.wal_bytes, None);
            assert_eq!(facts.rows_removed_by_filter, None);
            assert_eq!(facts.rows_removed_by_recheck, None);
            assert_eq!(scan.rows_read, None);
        }
    }
}
