//! PostgreSQL JSON and text EXPLAIN, with log deadlock registration.

use culprit_model::{
    Result, catalog_key,
    plan::{Claim, CodecRegistration, NoNativePlanFacts, PlanContributions, Probe},
};
use culprit_postgres_family_portable::plan as family;
#[cfg(feature = "plan-codecs")]
pub use family::{guessed_selectivity, mark_generic, parameter_guess};

#[cfg(feature = "plan-codecs")]
mod contributions;
pub mod deadlocks;
#[cfg(feature = "plan-codecs")]
mod decoder;
pub mod portable_facts;
mod text;

pub use deadlocks::{
    DEADLOCK_POSTGRES_LOG, MAX_POSTGRES_DEADLOCK_EDGES, postgres_deadlock_cycle_is_valid,
    postgres_log_lock_mode_is_valid,
};
#[cfg(feature = "plan-codecs")]
pub use decoder::{from_value, mark_planned_text};
pub use portable_facts::claim_portable_plan;

pub type OwnerFacts = NoNativePlanFacts;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostgresPlanRule {
    PartitionFiltering,
    HeapFetches,
    LossyBitmap,
    WorkersShort,
    Jit,
}

impl PostgresPlanRule {
    pub const fn id(self) -> culprit_model::PlanRuleId {
        culprit_model::PlanRuleId::from_static(match self {
            Self::PartitionFiltering => "partition-filtering",
            Self::HeapFetches => "heap-fetches",
            Self::LossyBitmap => "lossy-bitmap",
            Self::WorkersShort => "workers-short",
            Self::Jit => "jit",
        })
    }
}

pub const CODEC_POSTGRES_JSON: CodecRegistration<OwnerFacts> = CodecRegistration {
    requires_statement_binding: false,
    tag: "postgres-json",
    label: catalog_key!("engine.plans.format.postgres_json"),
    priority: 2,
    detect: detect_json,
    preflight: preflight_json,
    #[cfg(feature = "plan-codecs")]
    codec: Some(&decoder::JsonCodec),
    #[cfg(not(feature = "plan-codecs"))]
    codec: None,
};

pub const CODEC_POSTGRES_TEXT: CodecRegistration<OwnerFacts> = CodecRegistration {
    requires_statement_binding: false,
    tag: "postgres-text",
    label: catalog_key!("engine.plans.format.postgres_text"),
    priority: 4,
    detect: detect_text,
    preflight: preflight_text,
    #[cfg(feature = "plan-codecs")]
    codec: Some(&decoder::TextCodec),
    #[cfg(not(feature = "plan-codecs"))]
    codec: None,
};

#[cfg(feature = "plan-codecs")]
pub const PLAN_HOOKS: Option<&'static PlanContributions<OwnerFacts>> = Some(&contributions::HOOKS);

#[cfg(not(feature = "plan-codecs"))]
pub const PLAN_HOOKS: Option<&'static PlanContributions<OwnerFacts>> = None;

fn detect_json(probe: &Probe<'_>) -> Result<Claim> {
    let Some(json) = probe.json() else { return Ok(Claim::NoMatch) };
    let value = json.as_value();
    Ok(if family::is_explain(value) && !family::has_ysql_markers(value) {
        Claim::Shared(family::JSON_FAMILY)
    } else {
        Claim::NoMatch
    })
}

fn preflight_json(probe: &Probe<'_>) -> Result<()> {
    probe.json().map_or(Ok(()), |json| family::require_json_depth(json.as_value()))
}

fn detect_text(probe: &Probe<'_>) -> Result<Claim> {
    Ok(if probe.json().is_none() && text::recognized(probe.text) { Claim::Match } else { Claim::NoMatch })
}

fn preflight_text(probe: &Probe<'_>) -> Result<()> {
    text::require_operator_depth(probe.block)
}

#[cfg(test)]
mod tests;
