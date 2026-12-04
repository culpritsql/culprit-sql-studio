use culprit_core::engines::ids;

use std::collections::BTreeMap;

use culprit_core::{
    AnyNativePlan, Error, Plan, PlanKind, PlanNode, Result, YugabytePlanFacts, signals::DocdbMetrics, t,
};
use serde_json::Value;

fn number(v: &Value, key: &str) -> Option<f64> {
    v.get(key)?.as_f64().filter(|n| n.is_finite() && *n >= 0.0)
}
fn sum(v: &Value, keys: &[&str]) -> Option<f64> {
    keys.iter().filter_map(|key| number(v, key)).reduce(|a, b| a + b).filter(|n| n.is_finite())
}
fn metrics(v: &Value, node: bool) -> Option<DocdbMetrics> {
    let m = if node {
        DocdbMetrics {
            read_requests: sum(v, &["Storage Table Read Requests", "Storage Index Read Requests"]),
            write_requests: sum(v, &["Storage Table Write Requests", "Storage Index Write Requests"]),
            read_operations: sum(v, &["Storage Table Read Ops", "Storage Index Read Ops"]),
            rows_scanned: sum(v, &["Storage Table Rows Scanned", "Storage Index Rows Scanned"]),
            read_ms: sum(v, &["Storage Table Read Execution Time", "Storage Index Read Execution Time"]),
            write_ms: sum(v, &["Storage Table Write Execution Time", "Storage Index Write Execution Time"]),
            ..Default::default()
        }
    } else {
        DocdbMetrics {
            read_requests: number(v, "Storage Read Requests"),
            write_requests: number(v, "Storage Write Requests"),
            read_operations: number(v, "Storage Read Ops"),
            rows_scanned: number(v, "Storage Rows Scanned"),
            read_ms: number(v, "Storage Read Execution Time"),
            catalog_ms: number(v, "Catalog Read Execution Time"),
            ..Default::default()
        }
    };
    (m != DocdbMetrics::default()).then_some(m)
}

fn enrich(node: &mut PlanNode, v: &Value, nodes: &mut BTreeMap<u32, DocdbMetrics>) {
    node.facts_mut().estimated_rows_unavailable = number(v, "Plan Rows").is_none();
    if let Some(metrics) = metrics(v, true) {
        // DIST node counters are per-loop averages. The normalized PlanNode row fields are execution totals.
        if let Some(rows) = metrics.rows_scanned {
            node.rows_read = Some(rows * node.runs()).filter(|n| n.is_finite());
        }
        nodes.insert(node.id, metrics);
    }
    if let Some(filter) =
        ["Storage Filter", "Storage Index Filter"].iter().find_map(|k| v.get(k).and_then(Value::as_str))
    {
        node.predicate =
            Some(node.predicate.as_ref().map_or_else(|| filter.to_string(), |p| format!("({p}) AND ({filter})")));
        node.facts_mut().conditions.push(filter.into());
    }
    if let Some(guess) = crate::postgres::parameter_guess(node) {
        node.facts_mut().selectivity_guess = Some(guess.clone());
        node.props.insert(culprit_core::GUESSED_SELECTIVITY.into(), guess);
    }
    // No heap row/page enrichment or PostgreSQL buffer measurements can describe DocDB reads.
    node.table_rows = None;
    let facts = node.facts_mut();
    facts.heap_fetches = None;
    facts.lossy_heap_blocks = None;
    facts.exact_heap_blocks = None;
    if let Some(runtime) = &mut node.runtime {
        runtime.logical_reads = None;
        runtime.physical_reads = None;
        runtime.spill_pages = None;
    }
    let children = v.get("Plans").and_then(Value::as_array).into_iter().flatten().filter(|v| v.is_object());
    for (child, v) in node.children.iter_mut().zip(children) {
        enrich(child, v, nodes);
    }
}

pub fn parse(raw: &str, kind: PlanKind, statement: Option<&str>) -> Result<Plan> {
    if raw.len() > culprit_core::limits::MAX_RESULT_BYTES {
        return Err(Error::invalid(t!("provider.yugabyte.error.plan_too_big")));
    }
    let value: Value = serde_json::from_str(raw).map_err(|error| {
        Error::invalid(culprit_core::message!("provider.yugabyte.error.malformed_plan"))
            .with_hint(crate::json_parse_message(&error, Some(raw.as_bytes())))
    })?;
    from_json(&value, kind, statement, Some(raw))
}

pub fn from_value(value: &Value, kind: PlanKind, statement: Option<&str>) -> Result<Plan> {
    from_json(value, kind, statement, None)
}

fn from_json(value: &Value, kind: PlanKind, statement: Option<&str>, raw: Option<&str>) -> Result<Plan> {
    let mut portable = crate::postgres::portable_from_value(value, ids::YUGABYTE, kind, statement, raw)?;
    let top = value.as_array().and_then(|v| v.first()).unwrap_or(value);
    portable.facts.estimated_cost_unavailable = number(&top["Plan"], "Total Cost").is_none();
    let mut facts = YugabytePlanFacts { docdb: metrics(top, false), nodes: BTreeMap::new() };
    enrich(&mut portable.root, &top["Plan"], &mut facts.nodes);
    if kind == PlanKind::Generic {
        crate::postgres::mark_portable_generic(&mut portable);
    }
    let native = (facts.docdb.is_some() || !facts.nodes.is_empty()).then_some(AnyNativePlan::Yugabyte(facts));
    let mut plan = Plan::from_parts(portable, native)?;
    plan.compute_self_costs();
    Ok(plan)
}

pub fn native(plan: Plan) -> Result<Plan> {
    let raw = plan.raw.as_deref().ok_or_else(|| Error::invalid(t!("provider.yugabyte.error.no_plan_text")))?;
    let mut native = parse(raw, plan.kind, plan.statement.as_deref())?;
    // Native JSON describes the plan; the shared execution owner alone confirms its transaction settlement.
    native.facts_mut().execution_protection = plan.facts().execution_protection;
    let virtual_indexes = plan.facts().virtual_indexes.clone();
    if !virtual_indexes.is_empty() {
        native.facts_mut().virtual_indexes = virtual_indexes;
    }
    if let Some(indexes) = plan.props.get("VirtualIndexes") {
        native.edit_portable(|plan| {
            plan.props.insert("VirtualIndexes".into(), indexes.clone());
            Ok(())
        })?;
    }
    Ok(native)
}

pub fn redacted_constants(plan: &mut Plan) -> Result<()> {
    fn mark(node: &mut PlanNode) {
        if node.predicate.is_some() || node.seek_predicate.is_some() {
            let reason = t!("provider.yugabyte.plan.redacted_constants");
            node.facts_mut().selectivity_guess = Some(reason.clone());
            node.props.insert(culprit_core::GUESSED_SELECTIVITY.into(), reason);
        }
        for child in &mut node.children {
            mark(child);
        }
    }
    plan.edit_portable(|plan| {
        plan.facts.constants_redacted = true;
        mark(&mut plan.root);
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_enrichment_retains_confirmed_execution_protection_without_inventing_it_from_plan_json() {
        use culprit_core::plan_facts::ExecutionProtection;
        let raw = include_str!("../../providers/culprit-yugabyte/tests/data/scan.json");
        for (kind, protection) in [
            (PlanKind::Actual, Some(ExecutionProtection::RolledBackTransaction)),
            (PlanKind::Actual, None),
            (PlanKind::Estimated, None),
        ] {
            let mut executed = crate::postgres::parse(raw, kind, Some("SELECT * FROM public.orders")).unwrap();
            executed.facts_mut().execution_protection = protection;
            let enriched = native(executed).unwrap();
            assert_eq!(enriched.facts().execution_protection, protection);
            assert_eq!(enriched.engine, ids::YUGABYTE);
            assert_eq!(enriched.yugabyte_facts().unwrap().docdb.as_ref().unwrap().rows_scanned, Some(19_492.0));
        }
    }

    #[test]
    fn retained_qpm_plans_keep_redaction_and_missing_estimates() {
        let mut plan =
            parse(include_str!("../../providers/culprit-yugabyte/tests/data/qpm.json"), PlanKind::Estimated, None)
                .unwrap();
        redacted_constants(&mut plan).unwrap();
        assert!(plan.facts().constants_redacted && plan.facts().estimated_cost_unavailable);
        assert!(plan.nodes().iter().all(|n| n.facts().estimated_rows_unavailable));
        assert!(plan.root.facts().selectivity_guess.is_some());
        assert!(plan.root.kept_share().is_none());
        assert!(plan.root.act_rows.is_none() && plan.root.act_time_ms.is_none());
    }

    #[test]
    fn native_storage_filters_and_counters_without_heap_measurements() {
        let raw = include_str!("../../providers/culprit-yugabyte/tests/data/scan.json");
        let plan =
            parse(raw, PlanKind::Actual, Some("SELECT * FROM public.orders WHERE customer_id = 42 LIMIT 10")).unwrap();
        assert_eq!(plan.engine, ids::YUGABYTE);
        assert_eq!(plan.yugabyte_facts().unwrap().docdb.as_ref().unwrap().rows_scanned, Some(19_492.0));
        let scan = &plan.root.children[0];
        assert_eq!(scan.rows_read_total(), Some(19_492.0));
        assert!(scan.predicate.as_deref().unwrap().contains("customer_id = 42"));
        assert!(scan.facts().conditions.iter().any(|s| s.contains("customer_id = 42")));
        assert!(plan.nodes().iter().all(|n| n.table_rows.is_none() && n.facts().heap_fetches.is_none()));
    }

    #[test]
    fn repeated_docdb_reads_are_normalized_once_and_keep_native_per_loop_metrics() {
        let plan =
            parse(include_str!("../../providers/culprit-yugabyte/tests/data/loops.json"), PlanKind::Actual, None)
                .unwrap();
        let lookup = &plan.root.children[1];
        assert_eq!(lookup.runs(), 20.0);
        assert_eq!(lookup.act_rows, Some(20.0));
        assert_eq!(lookup.rows_read_total(), Some(20.0));
        let native = &plan.yugabyte_facts().unwrap().nodes[&lookup.id];
        assert_eq!(native.rows_scanned, Some(1.0));
        assert_eq!(native.read_requests, Some(1.0));
        assert_eq!(plan.yugabyte_facts().unwrap().docdb.as_ref().unwrap().read_requests, Some(21.0));
    }

    #[test]
    fn a_measured_zero_on_the_recorded_node_has_no_execution_total() {
        let raw = r#"{"Plan":{"Node Type":"Result","Plans":[null,{"Node Type":"Seq Scan","Storage Table Rows Scanned":0,"Actual Loops":4}]}}"#;
        let plan = parse(raw, PlanKind::Actual, None).unwrap();
        let node = &plan.root.children[0];
        let facts = plan.yugabyte_facts().unwrap();
        assert!(facts.docdb.is_none());
        assert_eq!(facts.nodes.len(), 1);
        assert_eq!(facts.nodes[&node.id].rows_scanned, Some(0.0));
        assert_eq!(node.rows_read_total(), Some(0.0));
        let wire = serde_json::to_value(&plan).unwrap();
        assert_eq!(wire["native"]["engine"], "yugabyte");
        assert!(wire["facts"].get("docdb").is_none());
        assert!(wire["root"]["children"][0]["facts"].get("docdb").is_none());
        let reopened: Plan = serde_json::from_value(wire).unwrap();
        assert_eq!(reopened.yugabyte_facts(), Some(facts));
    }

    #[test]
    fn invalid_native_values_are_unknown_and_estimates_never_invent_storage_counts() {
        let raw = r#"[{"Plan":{"Node Type":"Seq Scan","Plan Rows":4,"Storage Table Read Requests":-1,"Storage Table Read Ops":"NaN"}}]"#;
        let plan = parse(raw, PlanKind::Estimated, None).unwrap();
        assert!(plan.native().is_none());
        assert_eq!(plan.root.rows_read_total(), None);
    }

    #[test]
    fn generic_ysql_ranges_and_arrays_keep_the_shared_parameter_evidence() {
        for predicate in ["created_at >= $1", "id = ANY($1)"] {
            let raw = serde_json::json!([{"Plan":{"Node Type":"Seq Scan","Schema":"public","Relation Name":"orders",
                "Plan Rows":6667,"Total Cost":149,"Filter":predicate}}])
            .to_string();
            let mut plan = parse(&raw, PlanKind::Generic, None).unwrap();
            plan.edit_portable(|plan| {
                plan.root.table_rows = Some(20_000.0);
                Ok(())
            })
            .unwrap();
            assert!(plan.has_guess());
            assert_eq!(plan.root.kept_share(), None);
            assert_eq!(plan.guess(&plan.root), Some(culprit_core::Guess::Rows));
            assert!(!plan.root.facts().selectivity_guess.as_deref().unwrap().contains("may well use an index"));
        }
    }

    // What a plan says it can't know, and why one can't be read, word for word.
    #[test]
    fn plan_words_in_english() {
        let mut plan =
            parse(include_str!("../../providers/culprit-yugabyte/tests/data/qpm.json"), PlanKind::Estimated, None)
                .unwrap();
        redacted_constants(&mut plan).unwrap();
        assert_eq!(
            plan.root.facts().selectivity_guess.as_deref(),
            Some("This retained YSQL plan redacts constants; the original values cannot establish filter selectivity.")
        );
        let huge = " ".repeat(culprit_core::limits::MAX_RESULT_BYTES + 1);
        assert_eq!(
            parse(&huge, PlanKind::Estimated, None).unwrap_err().message,
            "The native YSQL plan exceeds the 8 MiB capture budget"
        );
        assert_eq!(parse("[", PlanKind::Estimated, None).unwrap_err().message, "YSQL returned malformed plan JSON");
        plan.edit_portable(|plan| {
            plan.raw = None;
            Ok(())
        })
        .unwrap();
        assert_eq!(native(plan).unwrap_err().message, "YSQL returned no native plan text");
    }
}
