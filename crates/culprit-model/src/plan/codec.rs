//! Owners contribute narrow plan policy, detectors, decoders, and typed presentation hooks.

use std::{collections::BTreeMap, fmt::Debug};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::{
    EngineId, EngineOwners, EngineRefusal, Error, ErrorCode, OwnerVisitor, OwnerWalkResult, PlanPolicy, Result, format,
    i18n::CatalogKey, message, t,
};

use super::{Deadlock, NativeLogLimits, PlanInsight, PlanView, PlanViewContext, PortablePlan};

/// A payload owned by the selected codec. The composed wire payload serializes as `engine` plus `facts`.
pub trait NativePlanFacts:
    Clone + Debug + Serialize + DeserializeOwned + EngineOwners<EngineId> + Send + Sync + 'static
{
    /// A composed wire sum already serializes as the native envelope. A single owner's payload does not.
    const WIRE_TAGGED: bool = false;

    fn owner(&self) -> &'static EngineId;
    fn is_empty(&self) -> bool;
    fn validate(&self, plan: &PortablePlan) -> Result<()>;
    fn rekey_nodes(&mut self, old_to_new: &BTreeMap<u32, u32>) -> Result<()>;
    fn redact(&mut self, plan: &PortablePlan, policy: &PlanPolicy) -> Result<()>;

    /// The composition checks producer-specific fields even when a plan has no attachment.
    fn validate_portable(plan: &PortablePlan) -> Result<()> {
        let _ = plan;
        Ok(())
    }

    fn claim_portable_owners(plan: &PortablePlan, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        let _ = (plan, visitor);
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, EngineOwners)]
#[engine_owners(api = crate)]
pub enum NoNativePlanFacts {}

impl NativePlanFacts for NoNativePlanFacts {
    fn owner(&self) -> &'static EngineId {
        match *self {}
    }
    fn is_empty(&self) -> bool {
        match *self {}
    }
    fn validate(&self, _: &PortablePlan) -> Result<()> {
        match *self {}
    }
    fn rekey_nodes(&mut self, _: &BTreeMap<u32, u32>) -> Result<()> {
        match *self {}
    }
    fn redact(&mut self, _: &PortablePlan, _: &PlanPolicy) -> Result<()> {
        match *self {}
    }
}

pub struct ParsedPlan<F> {
    pub plan: PortablePlan,
    pub native: Option<F>,
}

pub struct Probe<'a> {
    pub original: &'a str,
    pub document: &'a str,
    pub block: &'a str,
    pub text: &'a str,
    pub positioned: bool,
    json: Option<Value>,
    saved_plan: bool,
}

#[derive(Clone, Copy)]
pub struct JsonProbe<'a>(&'a Value);

impl<'a> Probe<'a> {
    pub fn new(
        original: &'a str,
        document: &'a str,
        block: &'a str,
        text: &'a str,
        mut positioned: bool,
    ) -> Result<Self> {
        let size = [original, document, block, text].into_iter().map(str::len).max().unwrap_or(0);
        if size > super::MAX_PLAN_BYTES {
            return Err(Error::invalid(t!(
                "engine.plans.too_large",
                size = format::digits((size / (1024 * 1024)).to_string())
            )));
        }
        let mut saved_plan = false;
        let json = if text.trim_start().starts_with(['{', '[']) {
            let original_json = (positioned && original.trim() == text.trim()).then_some(original);
            let mut value = decode_probe_json(original_json.unwrap_or(text), original_json.is_some())?;
            saved_plan = value.as_object().is_some_and(|object| {
                object.contains_key("plan_version")
                    || ["engine", "root", "total_cost"].iter().all(|key| object.contains_key(*key))
            });
            for _ in 0..3 {
                let outer = match &mut value {
                    Value::Array(items) if items.len() == 1 => &mut items[0],
                    other => other,
                };
                let Some(wrapper) = outer.as_object_mut().filter(|object| object.len() == 1) else { break };
                let Some(inner) = ["QUERY PLAN", "EXPLAIN", "explain"].iter().find_map(|key| wrapper.remove(*key))
                else {
                    break;
                };
                value = match inner {
                    Value::String(inner) => {
                        positioned = false;
                        decode_probe_json(&inner, false)?
                    }
                    other => other,
                };
            }
            Some(value)
        } else {
            None
        };
        Ok(Self { original, document, block, text, positioned, json, saved_plan })
    }

    pub fn is_saved_plan(&self) -> bool {
        self.saved_plan
    }

    /// Identify the saved format independently of validating its complete body.
    pub fn saved_owner(&self) -> Option<EngineId> {
        if !self.is_saved_plan() {
            return None;
        }
        let tag = self.json.as_ref()?.get("engine")?.as_str()?;
        serde_json::from_value(Value::String(tag.to_owned())).ok()
    }

    pub fn json(&self) -> Option<JsonProbe<'_>> {
        self.json.as_ref().map(JsonProbe)
    }
}

fn decode_probe_json(input: &str, positioned: bool) -> Result<Value> {
    serde_json::from_str(input).map_err(|error| {
        let reason = super::json_parse_message(&error, positioned.then_some(input.as_bytes()));
        Error::invalid(message!("plans.parse.invalid_json", reason = reason))
    })
}

impl<'a> JsonProbe<'a> {
    pub fn as_value(self) -> &'a Value {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    NoMatch,
    Match,
    Shared(&'static str),
}

pub trait PlanCodec: Sync {
    type Facts: NativePlanFacts;

    fn parse(&self, probe: &Probe<'_>, policy: &'static PlanPolicy) -> Result<ParsedPlan<Self::Facts>>;
    fn redact_raw(&self, text: &str, policy: &'static PlanPolicy) -> Result<Option<String>>;
}

pub struct CodecRegistration<F: NativePlanFacts> {
    /// A cached batch may contain multiple statements. A bare cache payload
    /// cannot authorize selecting one when the codec requires native binding.
    pub requires_statement_binding: bool,
    pub tag: &'static str,
    pub label: CatalogKey<'static>,
    pub priority: u16,
    pub detect: fn(&Probe<'_>) -> Result<Claim>,
    pub preflight: fn(&Probe<'_>) -> Result<()>,
    pub codec: Option<&'static dyn PlanCodec<Facts = F>>,
}

pub type ClockWitness = chrono::FixedOffset;

pub trait DeadlockCodec: Sync {
    fn parse(&self, text: &str, clock: Option<ClockWitness>) -> Result<Vec<Deadlock>>;
}

pub struct DeadlockRegistration {
    pub tag: &'static str,
    pub priority: u16,
    pub detect: fn(&str) -> Claim,
    pub codec: Option<&'static dyn DeadlockCodec>,
}

pub trait EventCodec: Sync {
    type Batch: EngineOwners<EngineId> + 'static;

    /// Refuses limits that aren't valid, and a file above them, before it reads anything.
    fn parse(&self, bytes: &[u8], limits: &NativeLogLimits) -> Result<Self::Batch>;
}

pub struct EventRegistration<E: EngineOwners<EngineId> + 'static> {
    pub tag: &'static str,
    pub codec: Option<&'static dyn EventCodec<Batch = E>>,
}

pub struct ContributionInput<'a> {
    pub plan: &'a PortablePlan,
    pub policy: &'static PlanPolicy,
    pub context: &'a PlanViewContext<'a>,
}

/// A comparison made by the owner from the selected original native inputs.
/// It contains no input values or hashes and is not part of the wire format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeRuntimeInputRelation {
    Same,
    Different,
    Unavailable,
}

pub type NativeOperand<'a, F> = (&'a PortablePlan, Option<&'a F>);
pub type CompareNativeInputs<F> = fn(NativeOperand<'_, F>, NativeOperand<'_, F>) -> NativeRuntimeInputRelation;

/// Two plans with their names. The caller has proved that both are measured runs of one statement with the same inputs.
pub type JudgeSameInputs = fn([(&PortablePlan, &str); 2]) -> Option<SameInputFinding>;

pub struct SameInputFinding {
    pub title: String,
    pub detail: String,
    /// The step that it is about in the first plan and in the second.
    pub steps: [u32; 2],
}

/// What an engine that records the inputs of a run can say of two of them.
pub struct RuntimeInputs<F> {
    pub compare: CompareNativeInputs<F>,
    pub judge_same: JudgeSameInputs,
}

pub struct PlanContributions<F> {
    pub runtime_inputs: Option<RuntimeInputs<F>>,
    pub insights: fn(ContributionInput<'_>, Option<&F>, &mut Vec<PlanInsight>) -> Result<()>,
    pub view: fn(ContributionInput<'_>, Option<&F>, &mut PlanView) -> Result<()>,
}

pub struct PlanRegistration<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static> {
    pub id: &'static EngineId,
    pub policy: &'static PlanPolicy,
    pub codecs: &'static [CodecRegistration<F>],
    pub deadlocks: &'static [DeadlockRegistration],
    pub events: &'static [EventRegistration<E>],
    pub hooks: Option<&'static PlanContributions<F>>,
}

#[derive(Debug)]
pub enum PlanReadError {
    Invalid(Error),
    Refused(EngineRefusal),
}

impl From<Error> for PlanReadError {
    fn from(error: Error) -> Self {
        Self::Invalid(error)
    }
}

impl From<EngineRefusal> for PlanReadError {
    fn from(refusal: EngineRefusal) -> Self {
        Self::Refused(refusal)
    }
}

impl PlanReadError {
    pub fn into_error(self) -> Error {
        match self {
            Self::Invalid(error) => error,
            Self::Refused(EngineRefusal::InvalidSource | EngineRefusal::DepthLimit) => {
                Error::invalid(t!("collection.invalid_source"))
            }
            Self::Refused(EngineRefusal::UnknownEngine { tag }) => {
                Error::invalid(message!("engine.connection.unknown_engine")).with_hint(tag.into_string())
            }
            Self::Refused(EngineRefusal::ParserNotInstalled { id } | EngineRefusal::DriverNotInstalled { id }) => {
                Error::new(ErrorCode::Unsupported, message!("engine.plans.unrecognized.json")).with_hint(id.to_string())
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanReadStep {
    Codec,
    Insights,
    Presentation,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_unwraps_three_json_envelopes_and_preserves_original_document() {
        let inner = serde_json::json!({"Plan": {"Node Type": "Seq Scan"}});
        let wrapped = serde_json::json!([{"QUERY PLAN": {"EXPLAIN": {"explain": inner.to_string()}}}]).to_string();
        let probe = Probe::new(&wrapped, &wrapped, &wrapped, &wrapped, true).unwrap();
        assert_eq!(probe.json().unwrap().as_value(), &inner);
        assert!(std::ptr::eq(probe.document, wrapped.as_str()));
        assert!(!probe.positioned);
        assert!(!probe.is_saved_plan());

        let object_only = r#"{"EXPLAIN":{"Plan":{"Node Type":"Seq Scan"}}}"#;
        assert!(Probe::new(object_only, object_only, object_only, object_only, true).unwrap().positioned);
    }

    #[test]
    fn saved_plan_discriminator_identifies_even_an_invalid_version_for_wire_validation() {
        for (text, expected) in [
            (r#"{"plan_version":0}"#, true),
            (r#"{"engine":"fixture","root":{},"total_cost":1}"#, true),
            (r#"{"EXPLAIN":{"plan_version":1}}"#, false),
            (r#"{"engine":"fixture","total_cost":1}"#, false),
        ] {
            assert_eq!(Probe::new(text, text, text, text, true).unwrap().is_saved_plan(), expected);
        }
    }
}
