//! YugabyteDB's native JSON plan and its separately scoped DocDB measurements.

use culprit_model::{
    EngineId, OwnerVisitor, OwnerWalkResult, Result, catalog_key,
    plan::{Claim, CodecRegistration, PlanContributions, PortablePlan, Probe},
};
use culprit_postgres_family_portable::plan as family;

#[cfg(feature = "plan-codecs")]
mod decoder;
mod facts;

#[cfg(feature = "plan-codecs")]
pub use decoder::{from_value, redacted_constants};
pub use facts::{DocdbMetrics, YugabytePlanFacts};

pub type OwnerFacts = YugabytePlanFacts;

pub const CODEC_YUGABYTE_JSON: CodecRegistration<OwnerFacts> = CodecRegistration {
    requires_statement_binding: false,
    tag: "yugabyte-json",
    label: catalog_key!("engine.plans.format.yugabyte_json"),
    priority: 3,
    detect,
    preflight,
    #[cfg(feature = "plan-codecs")]
    codec: Some(&decoder::JsonCodec),
    #[cfg(not(feature = "plan-codecs"))]
    codec: None,
};

// The portable projection already carries normalized rows. Native DocDB counts stay on the companion.
pub const PLAN_HOOKS: Option<&'static PlanContributions<OwnerFacts>> = None;

fn detect(probe: &Probe<'_>) -> Result<Claim> {
    let Some(json) = probe.json() else { return Ok(Claim::NoMatch) };
    let value = json.as_value();
    Ok(if !family::is_explain(value) {
        Claim::NoMatch
    } else if family::has_ysql_markers(value) {
        Claim::Match
    } else {
        Claim::Shared(family::JSON_FAMILY)
    })
}

fn preflight(probe: &Probe<'_>) -> Result<()> {
    probe.json().map_or(Ok(()), |json| family::require_json_depth(json.as_value()))
}

pub fn claim_portable_plan(plan: &PortablePlan, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
    family::portable_facts::claim_portable_plan(plan, visitor)?;
    if plan.nodes().into_iter().any(|node| {
        node.facts
            .table_indexes
            .iter()
            .flatten()
            .chain(node.facts.possible_index_columns.iter().flatten())
            .any(|index| index.hash_columns.is_some())
    }) {
        visitor.claim(&crate::ID)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "plan-codecs"))]
mod parser_limits;
