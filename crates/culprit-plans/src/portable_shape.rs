//! Required shape of a portable plan before opening its engine or running native fact deserializers.

#[cfg(test)]
use culprit_core::engines::ids;

use culprit_core::{NodeKind, Plan, PlanKind, PlanWarning, model::Properties, plan::PlanIndexHint};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{PortableInput, admission::PlanReadError};

/// The plan's neutral fields are decoded at ingress. Native fact maps remain uninterpreted until admission.
/// The field declarations preserve Serde's required member and duplicate member checks.
#[derive(Deserialize)]
#[allow(dead_code, reason = "Serde validates the wire shape before admission")]
struct Shape {
    plan_version: u32,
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
    #[serde(default, deserialize_with = "present_native")]
    native: Option<NativeHeader>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeHeader {
    engine: String,
    #[serde(rename = "facts")]
    _facts: serde::de::IgnoredAny,
}

fn present_native<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<NativeHeader>, D::Error> {
    NativeHeader::deserialize(input).map(Some)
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
    #[serde(default)]
    names: culprit_core::plan::PlanNodeNames,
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
        Ok(Self { text, shape })
    }

    /// Check the version, companion tag and operator IDs before opening either member of a request.
    pub fn require_header(&self) -> culprit_core::ResolveResult<()> {
        let matching_native = self.shape.native.as_ref().is_none_or(|native| {
            native.engine == self.shape.engine && matches!(native.engine.as_str(), "mssql" | "yugabyte" | "clickhouse")
        });
        let mut ids = std::collections::BTreeSet::new();
        let mut operators = vec![&self.shape.root];
        while let Some(node) = operators.pop() {
            if !ids.insert(node.id) {
                return Err(culprit_core::EngineRefusal::InvalidSource);
            }
            operators.extend(&node.children);
        }
        if !matching_native || self.shape.plan_version != culprit_core::plan::PLAN_WIRE_VERSION {
            return Err(culprit_core::EngineRefusal::InvalidSource);
        }
        Ok(())
    }

    pub(crate) fn tag(&self) -> &str {
        &self.shape.engine
    }

    pub(crate) fn decode(
        self,
        roster: &culprit_core::Roster,
        expected: Option<&culprit_core::EngineId>,
        enter_decoder: impl FnOnce(),
    ) -> culprit_core::Result<Plan> {
        Plan::preflight_wire(self.text.as_bytes(), roster, expected)?;
        enter_decoder();
        Plan::decode_wire(self.text.as_bytes(), roster, expected)
    }

    pub(crate) fn carries(&self, claim: RawFact) -> bool {
        match claim.scope {
            FactScope::Plan => claim.matches(&self.shape.facts),
            FactScope::Operator => self.shape.root.carries(claim),
        }
    }
}

impl Operator {
    fn carries(&self, claim: RawFact) -> bool {
        let own = match claim.scope {
            FactScope::Plan => unreachable!("plan-level claims do not visit operators"),
            FactScope::Operator => claim.matches(&self.facts),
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
}

#[cfg(test)]
pub(crate) mod raw_claim_tests {
    use super::*;
    use crate::admission::{BUILTIN_PLAN_FORMATS, PlanRoster};
    use culprit_core::{EngineId, EngineRefusal};

    pub(crate) struct NormalizationCase {
        scope: FactScope,
        field: &'static str,
        valid: Value,
        discarded: Value,
    }

    impl NormalizationCase {
        pub(crate) fn new(scope: FactScope, field: &'static str, valid: Value, discarded: Value) -> Self {
            Self { scope, field, valid, discarded }
        }

        pub(crate) fn number(scope: FactScope, field: &'static str) -> Self {
            Self::new(scope, field, 0.into(), (-1).into())
        }
    }

    pub(crate) fn assert_normalization_claims(
        declarations: &[RawFact],
        cases: Vec<NormalizationCase>,
        owners: &[EngineId],
    ) {
        assert_eq!(declarations.len(), cases.len());
        let base = crate::parse_fixture_plan("QUERY PLAN\n`--SCAN orders").unwrap();
        let base = serde_json::to_value(base).unwrap();
        let foreign = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
        let full = culprit_portable_roster::builtin_roster();
        let reader = PlanRoster::new(&full, BUILTIN_PLAN_FORMATS);
        let ordinary = base.to_string();
        let ordinary = PortablePlan::from_wire(&ordinary).unwrap();
        assert!(declarations.iter().all(|claim| !ordinary.carries(*claim)));
        for (index, case) in cases.into_iter().enumerate() {
            let NormalizationCase { scope, field, valid, discarded } = case;
            let at = match scope {
                FactScope::Plan => "/facts",
                FactScope::Operator => "/root/facts",
            };
            let expected = base.pointer(at).and_then(|fields| fields.get(field));
            let put = |value| {
                let mut wire = base.clone();
                wire.pointer_mut(at).unwrap()[field] = value;
                wire
            };
            let normalized = |wire: &Value| serde_json::from_value::<Plan>(wire.clone()).unwrap();

            let valid = put(valid);
            let typed = normalized(&valid);
            let typed_wire = serde_json::to_value(&typed).unwrap();
            assert_ne!(typed_wire.pointer(at).and_then(|fields| fields.get(field)), expected, "{field}");
            assert!(foreign.admit_value(&typed).is_err(), "{field} lost its typed owner");
            let discarded = put(discarded);
            let typed = normalized(&discarded);
            let typed_wire = serde_json::to_value(&typed).unwrap();
            assert_eq!(typed_wire.pointer(at).and_then(|fields| fields.get(field)), expected, "{field}");
            assert!(foreign.admit_value(&typed).is_ok(), "{field} must have disappeared during typed normalization");

            for mut wire in [valid, discarded] {
                let source = wire.to_string();
                let envelope = PortablePlan::from_wire(&source).unwrap();
                let matched: Vec<_> = declarations
                    .iter()
                    .enumerate()
                    .filter(|(_, claim)| envelope.carries(**claim))
                    .map(|(i, _)| i)
                    .collect();
                assert_eq!(matched, [index], "{field}");
                for error in [
                    reader.parse(&source, None, |step, _| panic!("{field} entered {step:?}")),
                    reader.decode_portable(&source, |step, _| panic!("{field} entered {step:?}")),
                ] {
                    assert!(matches!(error, Err(PlanReadError::Refused(EngineRefusal::InvalidSource))), "{field}");
                }

                for owner in owners {
                    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(owner)).unwrap();
                    let reader = PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS);
                    wire["engine"] = serde_json::to_value(owner).unwrap();
                    let mut decodes = 0;
                    reader
                        .decode_portable(&wire.to_string(), |_, _| decodes += 1)
                        .unwrap_or_else(|error| panic!("{owner:?} {field}: {error:?}"));
                    assert_eq!(decodes, 1, "{owner:?} {field}");
                }
            }
        }
    }
}
