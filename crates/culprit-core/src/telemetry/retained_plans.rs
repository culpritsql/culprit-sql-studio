//! Native plan-cache evidence has an independent lifetime from a statement's running totals.
use super::{DateTime, Deserialize, Serialize, TS};
use culprit_model::{native_counters::NativeCounterSet, plan::DefinitionPayload, time::canonical_time};
use culprit_protocol::query_definitions::PlanDefinition;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct NativeRetainedPlan {
    pub definition: PlanDefinition,
    pub counters: NativeCounterSet,
    pub first_used: Option<String>,
    pub last_used: Option<String>,
}
impl NativeRetainedPlan {
    pub fn is_valid(&self) -> bool {
        self.definition.is_valid()
            && self.counters.is_valid()
            && [&self.first_used, &self.last_used].into_iter().flatten().all(|at| canonical_time(at).is_ok())
            && self.counters.identity.id==self.definition.id
            && self.first_used.as_ref().zip(self.last_used.as_ref()).is_none_or(|(first,last)|matches!((DateTime::parse_from_rfc3339(first),DateTime::parse_from_rfc3339(last)),(Ok(first),Ok(last)) if first<=last))
    }
    pub(super) fn redact(&mut self, profile: &culprit_model::Profile) {
        if let DefinitionPayload::Available { text, .. } = &self.definition.plan {
            self.definition.plan = crate::telemetry::plan_for_profile(text, profile);
        }
    }
}
