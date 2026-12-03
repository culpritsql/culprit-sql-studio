//! Required shape of a portable plan before opening its engine or running native fact deserializers.

use culprit_core::{NodeKind, Plan, PlanKind, PlanWarning, model::Properties, plan::PlanIndexHint};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{PortableInput, admission::PlanReadError};

/// The plan's neutral fields are decoded at ingress. Native fact maps remain uninterpreted until admission.
/// The field declarations preserve Serde's required member and duplicate member checks.
#[derive(Deserialize)]
#[allow(dead_code, reason = "Serde validates the wire shape before admission")]
struct Shape {
    engine: String,
    kind: PlanKind,
    statement: Option<String>,
    total_cost: f64,
    root: Operator,
    warnings: Vec<PlanWarning>,
    index_hints: Vec<PlanIndexHint>,
    props: Properties,
    facts: Map<String, Value>,
    raw: Option<String>,
    insights: Option<culprit_core::PlanInsights>,
    view: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[allow(dead_code, reason = "Serde validates the wire shape before admission")]
struct Operator {
    id: u32,
    op: String,
    kind: NodeKind,
    detail: Option<String>,
    object: Option<String>,
    index: Option<String>,
    seek_predicate: Option<String>,
    predicate: Option<String>,
    est_rows: f64,
    est_executions: f64,
    act_rows: Option<f64>,
    act_executions: Option<f64>,
    rows_read: Option<f64>,
    table_rows: Option<f64>,
    subtree_cost: f64,
    self_cost: f64,
    act_time_ms: Option<f64>,
    runtime: Option<Map<String, Value>>,
    warnings: Vec<PlanWarning>,
    props: Properties,
    facts: Map<String, Value>,
    children: Vec<Operator>,
}

/// A structurally checked request operand that has not opened its owner or native facts.
pub struct PortablePlan<'a> {
    text: &'a str,
    input: PortableInput,
    shape: Shape,
}

impl<'a> PortablePlan<'a> {
    pub fn from_wire(text: &'a str) -> Result<Self, PlanReadError> {
        Self::read(text, PortableInput::Wire).map_err(Into::into)
    }

    pub(crate) fn read(text: &'a str, input: PortableInput) -> culprit_core::Result<Self> {
        if text.len() > crate::MAX_PLAN_BYTES {
            return Err(crate::too_large(text.len()));
        }
        let shape: Shape = crate::decode_saved_json(text, input, || {})?;
        input.require_operator_depth(&shape.root, |node| &node.children)?;
        Ok(Self { text, input, shape })
    }

    pub(crate) fn tag(&self) -> &str {
        &self.shape.engine
    }

    pub(crate) fn decode(self, enter_decoder: impl FnOnce()) -> culprit_core::Result<Plan> {
        crate::decode_saved_json(self.text, self.input, enter_decoder)
    }

    pub(crate) fn has_showplan_native_facts(&self) -> bool {
        fn present(facts: &Map<String, Value>, key: &str) -> bool {
            facts.get(key).is_some_and(|fact| !fact.is_null())
        }
        fn node_has_native(node: &Operator) -> bool {
            node.runtime.as_ref().is_some_and(|runtime| present(runtime, "page_server_io"))
                || present(&node.facts, "scan_completion")
                || matches!(
                    node.facts.get("relational_input").and_then(|fact| fact.get("kind")).and_then(Value::as_str),
                    Some("table-valued-parameter" | "local-table-variable")
                )
                || node.children.iter().any(node_has_native)
        }
        present(&self.shape.facts, "current_type_schema")
            || present(&self.shape.facts, "memory_grant_feedback")
            || node_has_native(&self.shape.root)
    }
}
