//! Owners contribute narrow plan policy, detectors, decoders, and typed presentation hooks.

use std::{collections::BTreeMap, fmt::Debug};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::{
    EngineId, EngineOwners, EngineRefusal, Error, ErrorCode, OwnerVisitor, OwnerWalkResult, PlanPolicy, Result,
    i18n::CatalogKey, message, t,
};

use super::{Deadlock, NativeLogLimits, PlanInsight, PlanView, PlanViewContext, PortablePlan};

/// A payload owned by the selected codec. The composed wire payload serializes as `engine` plus `facts`.
pub trait NativePlanFacts:
    Clone + Debug + Serialize + DeserializeOwned + EngineOwners<EngineId> + Send + Sync + 'static
{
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum NoNativePlanFacts {}

impl EngineOwners<EngineId> for NoNativePlanFacts {
    fn visit_engine_owners(&self, _: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        match *self {}
    }
}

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
}

#[derive(Clone, Copy)]
pub struct JsonProbe<'a>(&'a Value);

impl<'a> Probe<'a> {
    pub fn new(original: &'a str, document: &'a str, block: &'a str, text: &'a str, positioned: bool) -> Result<Self> {
        let size = [original, document, block, text].into_iter().map(str::len).max().unwrap_or(0);
        if size > super::MAX_PLAN_BYTES {
            return Err(Error::invalid(t!("engine.plans.too_large", size = (size / (1024 * 1024)).to_string())));
        }
        let json = if text.trim_start().starts_with(['{', '[']) {
            let original_json = (positioned && original.trim() == text.trim()).then_some(original);
            let input = original_json.unwrap_or(text);
            Some(serde_json::from_str(input).map_err(|error| {
                let reason = super::json_parse_message(&error, original_json.map(str::as_bytes));
                Error::invalid(message!("plans.parse.invalid_json", reason = reason))
            })?)
        } else {
            None
        };
        Ok(Self { original, document, block, text, positioned, json })
    }

    pub fn json(&self) -> Option<JsonProbe<'_>> {
        self.json.as_ref().map(JsonProbe)
    }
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

pub struct PlanContributions<F> {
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
