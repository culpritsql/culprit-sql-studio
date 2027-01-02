use culprit_model::{
    Result,
    plan::{MAX_PLAN_DEPTH, too_deep},
};
use serde_json::Value;

#[cfg(feature = "plan-codecs")]
use super::json::operator;
use super::{CLICKHOUSE_MAX_PLAN_NODES as MAX_NODES, shape::invalid};
#[cfg(feature = "plan-codecs")]
use culprit_model::plan::{PlanKind, PlanNode};
use std::collections::BTreeMap;

pub(super) fn version(value: &Value) -> Option<u64> {
    integer(&value["Version"])
}

pub(super) fn recognized(value: &Value) -> bool {
    version(value) == Some(1) && step_id(&value["Root"]).is_ok() && value["Nodes"].is_array()
}

#[cfg(feature = "plan-codecs")]
pub(super) fn parse(value: &Value) -> Result<(PlanKind, PlanNode)> {
    let mut graph = Graph { remaining: records(value)?, visited: 0, has_statistics: false };
    let root = graph.visit(&step_id(&value["Root"])?, 0)?;
    if !graph.remaining.is_empty() {
        return Err(invalid());
    }
    let kind = if graph.has_statistics { PlanKind::Actual } else { PlanKind::Compiled };
    Ok((kind, root))
}

fn records(value: &Value) -> Result<BTreeMap<String, &Value>> {
    let nodes = value["Nodes"].as_array().ok_or_else(invalid)?;
    if nodes.len() > MAX_NODES as usize {
        return Err(too_deep());
    }
    let mut records = BTreeMap::new();
    for node in nodes {
        let id = step_id(&node["NodeId"])?;
        if records.insert(id, node).is_some() {
            return Err(invalid());
        }
    }
    Ok(records)
}

pub(super) fn require_operator_depth(value: &Value) -> Result<()> {
    let mut records = records(value)?;
    let mut pending = vec![(step_id(&value["Root"])?, 1)];
    while let Some((key, depth)) = pending.pop() {
        let record = records.remove(&key).ok_or_else(invalid)?;
        if depth > MAX_PLAN_DEPTH {
            return Err(too_deep());
        }
        for child in record["Children"].as_array().ok_or_else(invalid)? {
            pending.push((step_id(child)?, depth + 1));
        }
    }
    if !records.is_empty() {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(feature = "plan-codecs")]
struct Graph<'a> {
    remaining: BTreeMap<String, &'a Value>,
    visited: u32,
    has_statistics: bool,
}

#[cfg(feature = "plan-codecs")]
impl Graph<'_> {
    fn visit(&mut self, key: &str, depth: usize) -> Result<PlanNode> {
        if depth >= MAX_PLAN_DEPTH {
            return Err(too_deep());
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
            .map(|child| self.visit(&step_id(child)?, depth + 1))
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

#[cfg(feature = "plan-codecs")]
fn label(value: &Value) -> Result<&str> {
    value.as_str().filter(|s| !s.is_empty()).ok_or_else(invalid)
}

/// ClickHouse writes it as a text or as a number.
fn step_id(value: &Value) -> Result<String> {
    match value {
        Value::String(id) if !id.is_empty() => Ok(id.clone()),
        Value::Number(id) if id.is_u64() => Ok(id.to_string()),
        _ => Err(invalid()),
    }
}

#[cfg(all(test, feature = "plan-codecs"))]
mod tests {
    use super::super::json::{parse, parse_recorded};
    use super::super::{ClickHousePlanFacts, recorded_operator_shape};
    use super::*;
    use culprit_model::plan::{ParsedPlan, PlanWire};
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
            let plan = parse(&native.to_string()).unwrap();
            plan.native.unwrap().operator_shape.unwrap()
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
        let plan = parse(&source).unwrap();
        assert_eq!(plan.plan.engine, crate::ID);
        assert_eq!(plan.plan.kind, PlanKind::Actual);
        assert_eq!(
            (plan.plan.root.op.as_str(), plan.plan.root.act_rows, plan.plan.root.act_time_ms),
            ("Aggregating", Some(1.), Some(2.5))
        );
        assert_eq!(plan.plan.root.children[0].act_rows, Some(0.));
        assert_eq!(plan.plan.root.children[0].act_time_ms, None);
        let steps = plan.plan.nodes();
        assert!(steps.iter().all(|step| step.facts().estimated_rows_unavailable), "ClickHouse estimates no rows");
        assert_eq!(plan.plan.raw.as_deref(), Some(source.as_str()));
        let saved = PlanWire::from_parts(plan.plan, plan.native).unwrap();
        let shape = recorded_operator_shape(&saved).unwrap();
        let wire = serde_json::to_value(&saved).unwrap();
        assert_eq!(wire["plan_version"], 1);
        let reopened: PlanWire<ClickHousePlanFacts> = serde_json::from_value(wire).unwrap();
        assert_eq!(recorded_operator_shape(&reopened), Some(shape));
    }

    /// From 26.12, which writes the IDs as numbers.
    #[test]
    fn steps_that_are_numbered_make_the_same_tree_as_steps_with_a_text() {
        let numbered = json!({"Version":1,"Root":10,"Nodes":[
            {"NodeId":17,"NodeType":"ReadFromMergeTree","Children":[],"Statistics":{
                "IO":{"OutputRows":0},"Stages":[]}},
            {"NodeId":10,"NodeType":"Aggregating","Children":[17],"Statistics":{
                "IO":{"OutputRows":1},"Time":{"StepTimeNs":2500000,"BranchTimeNs":4000000},"Stages":[]}}
        ]});
        assert!(super::recognized(&numbered));
        super::require_operator_depth(&numbered).unwrap();
        let [numbered, named] = [numbered, recorded()].map(|plan| parse_recorded(&plan.to_string()).unwrap().unwrap());
        assert_eq!(numbered.native, named.native);
        let steps = |plan: &ParsedPlan<ClickHousePlanFacts>| {
            plan.plan.nodes().iter().map(|step| (step.op.clone(), step.act_rows, step.act_time_ms)).collect::<Vec<_>>()
        };
        assert_eq!(steps(&numbered), steps(&named));
        for broken in [json!(-1), json!(1.5), json!(true), json!(null), json!("")] {
            let mut data = recorded();
            data["Nodes"][0]["NodeId"] = broken;
            assert!(parse(&data.to_string()).is_err());
        }
    }

    #[test]
    fn a_recorded_plan_without_statistics_preserves_the_planned_steps() {
        let mut data = recorded();
        for node in data["Nodes"].as_array_mut().unwrap() {
            node.as_object_mut().unwrap().remove("Statistics");
        }
        let plan = parse(&data.to_string()).unwrap();
        assert_eq!(plan.plan.kind, PlanKind::Compiled);
        assert_eq!(plan.plan.root.children.len(), 1);
        assert_eq!(plan.plan.root.act_rows, None);
        assert_eq!(plan.native.unwrap().operator_shape.unwrap().steps, 2);
    }

    #[test]
    fn estimated_tree_and_unavailable_recorded_documents_carry_no_shape() {
        let estimated = r#"[{"Plan":{"Node Type":"ReadFromMergeTree"}}]"#;
        let plan = parse(estimated).unwrap();
        assert_eq!(plan.plan.kind, PlanKind::Estimated);
        assert!(plan.native.is_none());
        for raw in ["{}", r#"{"Error":"unavailable"}"#, r#"{"Version":2}"#] {
            assert!(parse_recorded(raw).unwrap().is_none());
        }
    }

    #[test]
    fn broken_or_unrepresentable_graphs_cannot_supply_a_partial_measured_tree() {
        for children in [json!([]), json!(["10"]), json!(["17", "17"]), json!(["missing"])] {
            let mut data = recorded();
            data["Nodes"][1]["Children"] = children;
            assert!(parse(&data.to_string()).is_err());
        }
        let mut data = recorded();
        data["Nodes"][0]["NodeId"] = json!("10");
        assert!(parse(&data.to_string()).is_err());
        data["Version"] = json!(2);
        assert!(!super::recognized(&data));
    }
}
