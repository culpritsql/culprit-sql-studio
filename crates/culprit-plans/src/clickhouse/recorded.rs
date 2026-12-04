//! Version 1 of the query_log flat plan. Node IDs link the recorded topology independently of array order.
#[cfg(test)]
use culprit_core::engines::ids;

use super::*;
use std::collections::BTreeMap;

pub(super) fn version(value: &Value) -> Option<u64> {
    integer(&value["Version"])
}

pub(super) fn recognized(value: &Value) -> bool {
    version(value) == Some(1) && value["Root"].is_string() && value["Nodes"].is_array()
}

pub(super) fn parse(value: &Value) -> Result<(PlanKind, PlanNode)> {
    let mut graph = Graph { remaining: records(value)?, visited: 0, has_statistics: false };
    let root = graph.visit(label(&value["Root"])?, 0)?;
    if !graph.remaining.is_empty() {
        return Err(invalid());
    }
    let kind = if graph.has_statistics { PlanKind::Actual } else { PlanKind::Compiled };
    Ok((kind, root))
}

fn records(value: &Value) -> Result<BTreeMap<&str, &Value>> {
    let nodes = value["Nodes"].as_array().ok_or_else(invalid)?;
    if nodes.len() > MAX_NODES as usize {
        return Err(culprit_core::plan::too_deep());
    }
    let mut records = BTreeMap::new();
    for node in nodes {
        let id = label(&node["NodeId"])?;
        if records.insert(id, node).is_some() {
            return Err(invalid());
        }
    }
    Ok(records)
}

pub(super) fn require_operator_depth(value: &Value) -> Result<()> {
    let mut records = records(value)?;
    let mut pending = vec![(label(&value["Root"])?, 1)];
    while let Some((key, depth)) = pending.pop() {
        let record = records.remove(key).ok_or_else(invalid)?;
        if depth > culprit_core::MAX_PLAN_DEPTH {
            return Err(culprit_core::plan::too_deep());
        }
        for child in record["Children"].as_array().ok_or_else(invalid)? {
            pending.push((label(child)?, depth + 1));
        }
    }
    Ok(())
}

struct Graph<'a> {
    remaining: BTreeMap<&'a str, &'a Value>,
    visited: u32,
    has_statistics: bool,
}

impl Graph<'_> {
    fn visit(&mut self, key: &str, depth: usize) -> Result<PlanNode> {
        if depth >= culprit_core::MAX_PLAN_DEPTH {
            return Err(culprit_core::plan::too_deep());
        }
        // A missing, shared or cyclic step cannot be represented as an independent measured subtree.
        let record = self.remaining.remove(key).ok_or_else(invalid)?;
        self.visited += 1;
        let id = self.visited;
        let op = label(&record["NodeType"])?;
        let children = record["Children"]
            .as_array()
            .ok_or_else(invalid)?
            .iter()
            .map(|child| self.visit(label(child)?, depth + 1))
            .collect::<Result<_>>()?;
        let mut node = operator(op, id, children);
        node.detail = record["Description"].as_str().map(str::to_owned);
        if let Some(statistics) = record.get("Statistics") {
            if !statistics.is_object() || !statistics["Stages"].is_array() {
                return Err(invalid());
            }
            self.has_statistics = true;
            node.act_rows = integer(&statistics["IO"]["OutputRows"]).map(|n| n as f64);
            node.act_time_ms = integer(&statistics["Time"]["StepTimeNs"]).map(|ns| ns as f64 / 1_000_000.);
        }
        Ok(node)
    }
}

fn integer(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        let text = value.as_str()?;
        text.parse::<u64>().ok().filter(|number| number.to_string() == text)
    })
}

fn label(value: &Value) -> Result<&str> {
    value.as_str().filter(|s| !s.is_empty()).ok_or_else(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn recorded() -> Value {
        // Native v1 flat JSON. File order need not be traversal order.
        json!({"Version":1,"Root":"10","Nodes":[
            {"NodeId":"17","NodeType":"ReadFromMergeTree","Children":[],"Statistics":{
                "IO":{"OutputRows":0},"Stages":[]}},
            {"NodeId":"10","NodeType":"Aggregating","Children":["17"],"Statistics":{
                "IO":{"OutputRows":1},"Time":{"StepTimeNs":2500000,"BranchTimeNs":4000000},"Stages":[]}}
        ]})
    }

    #[test]
    fn archived_operator_shape_compares_topology_without_recording_runtime_values_or_expressions() {
        let shape = |native: &Value| {
            let plan = crate::parse_fixture_plan(&native.to_string()).unwrap();
            crate::clickhouse::recorded_operator_shape(&plan).unwrap()
        };
        let mut native = recorded();
        let baseline = shape(&native);
        assert_eq!((baseline.steps, baseline.aggregates, baseline.sorts), (2, 1, 0));
        native["Nodes"][0]["Description"] = json!("sensitive predicate");
        native["Nodes"][1]["Statistics"]["Time"]["StepTimeNs"] = json!(88);
        native["Nodes"].as_array_mut().unwrap().reverse();
        assert_eq!(shape(&native), baseline);
        native["Nodes"][0]["NodeType"] = json!("Sorting");
        let slower = shape(&native);
        assert_ne!(slower.fingerprint, baseline.fingerprint);
        assert_eq!((slower.steps, slower.aggregates, slower.sorts), (2, 0, 1));
    }

    #[test]
    fn imports_the_recorded_shape_and_each_steps_own_measurements() {
        let source = recorded().to_string();
        let plan = crate::parse_fixture_plan(&source).unwrap();
        assert_eq!(plan.engine, ids::CLICKHOUSE);
        assert_eq!(plan.kind, PlanKind::Actual);
        assert_eq!(
            (plan.root.op.as_str(), plan.root.act_rows, plan.root.act_time_ms),
            ("Aggregating", Some(1.), Some(2.5))
        );
        assert_eq!(plan.root.children[0].act_rows, Some(0.));
        assert_eq!(plan.root.children[0].act_time_ms, None);
        assert_eq!(plan.raw.as_deref(), Some(source.as_str()));
        let shape = plan.clickhouse_facts().unwrap().operator_shape.as_ref().unwrap();
        let wire = serde_json::to_value(&plan).unwrap();
        assert_eq!(wire["native"]["engine"], "clickhouse");
        let reopened: Plan = serde_json::from_value(wire).unwrap();
        assert_eq!(recorded_operator_shape(&reopened).as_ref(), Some(shape));
    }

    #[test]
    fn a_recorded_plan_without_statistics_preserves_the_planned_steps() {
        let mut data = recorded();
        for node in data["Nodes"].as_array_mut().unwrap() {
            node.as_object_mut().unwrap().remove("Statistics");
        }
        let plan = crate::parse_retained_fixture(&data.to_string(), ids::CLICKHOUSE).unwrap();
        assert_eq!(plan.kind, PlanKind::Compiled);
        assert_eq!(plan.root.children.len(), 1);
        assert_eq!(plan.root.act_rows, None);
        assert_eq!(recorded_operator_shape(&plan).unwrap().steps, 2);
    }

    #[test]
    fn estimated_tree_and_unavailable_recorded_documents_carry_no_shape() {
        let estimated = r#"[{"Plan":{"Node Type":"ReadFromMergeTree"}}]"#;
        let plan = crate::clickhouse::parse(estimated).unwrap();
        assert_eq!(plan.kind, PlanKind::Estimated);
        assert!(plan.native().is_none());
        assert!(recorded_operator_shape(&plan).is_none());
        for raw in ["{}", r#"{"Error":"unavailable"}"#, r#"{"Version":2}"#] {
            assert!(parse_recorded(raw).unwrap().is_none());
        }
    }

    #[test]
    fn broken_or_unrepresentable_graphs_cannot_supply_a_partial_measured_tree() {
        for children in [json!([]), json!(["10"]), json!(["17", "17"]), json!(["missing"])] {
            let mut data = recorded();
            data["Nodes"][1]["Children"] = children;
            assert!(crate::parse_fixture_plan(&data.to_string()).is_err());
        }
        let mut data = recorded();
        data["Nodes"][0]["NodeId"] = json!("10");
        assert!(crate::parse_fixture_plan(&data.to_string()).is_err());
        data["Version"] = json!(2);
        assert!(crate::detect(&data.to_string()).is_none());
    }
}
