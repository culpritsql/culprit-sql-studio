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

    pub(crate) fn carries(&self, claim: RawFact) -> bool {
        match claim.scope {
            FactScope::Plan => claim.matches(&self.shape.facts),
            FactScope::Operator | FactScope::Runtime => self.shape.root.carries(claim),
        }
    }
}

impl Operator {
    fn carries(&self, claim: RawFact) -> bool {
        let own = match claim.scope {
            FactScope::Plan => unreachable!("plan-level claims do not visit operators"),
            FactScope::Operator => claim.matches(&self.facts),
            FactScope::Runtime => self.runtime.as_ref().is_some_and(|runtime| claim.matches(runtime)),
        };
        own || self.children.iter().any(|child| child.carries(claim))
    }
}

/// A native codec declares fields whose producer must be checked before typed normalization.
#[derive(Clone, Copy)]
pub(crate) struct RawFact {
    scope: FactScope,
    field: &'static str,
    claims: fn(&Value) -> bool,
}

impl RawFact {
    pub(crate) const fn present(scope: FactScope, field: &'static str) -> Self {
        Self::when(scope, field, |value| !value.is_null())
    }

    pub(crate) const fn when(scope: FactScope, field: &'static str, claims: fn(&Value) -> bool) -> Self {
        Self { scope, field, claims }
    }

    fn matches(self, facts: &Map<String, Value>) -> bool {
        facts.get(self.field).is_some_and(self.claims)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum FactScope {
    Plan,
    Operator,
    Runtime,
}
