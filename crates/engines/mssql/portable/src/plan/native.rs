use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    EngineId, PlanPolicy, Result,
    plan::{NativePlanFacts, PortablePlan, decode_node_map},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{MssqlCurrentTypeSchema, PlanPageServerIo, invalid_data};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(deny_unknown_fields)]
#[engine_owners(fixed = crate::ID)]
#[ts(export)]
pub struct MssqlPlanFacts {
    /// Type metadata from the current catalog at its own clock, independent of plan compilation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub current_type_schema: Option<Box<MssqlCurrentTypeSchema>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "decode_node_map")]
    #[ts(as = "Option<BTreeMap<String, PlanPageServerIo>>", optional)]
    pub page_server_io: BTreeMap<u32, PlanPageServerIo>,
}

impl MssqlPlanFacts {
    pub fn with_current_type_schema(
        original: Option<&Self>,
        schema: Option<Box<MssqlCurrentTypeSchema>>,
    ) -> Option<Self> {
        let mut facts = original.cloned().unwrap_or_default();
        facts.current_type_schema = schema;
        (!facts.is_empty()).then_some(facts)
    }
}

impl NativePlanFacts for MssqlPlanFacts {
    fn claim_portable_owners(
        plan: &PortablePlan,
        visitor: &mut culprit_model::OwnerVisitor<'_, EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        super::claim_portable_plan(plan, visitor)
    }

    fn owner(&self) -> &'static EngineId {
        crate::PLAN_POLICY.id
    }

    fn is_empty(&self) -> bool {
        self.current_type_schema.is_none() && self.page_server_io.is_empty()
    }

    fn validate(&self, plan: &PortablePlan) -> Result<()> {
        let ids: BTreeSet<_> = plan.nodes().into_iter().map(|node| node.id).collect();
        if plan.engine != crate::ID
            || self.is_empty()
            || self.current_type_schema.as_ref().is_some_and(|schema| !schema.is_valid())
            || self.page_server_io.iter().any(|(id, io)| !ids.contains(id) || !io.is_valid())
        {
            return Err(invalid_data());
        }
        Ok(())
    }

    fn rekey_nodes(&mut self, old_to_new: &BTreeMap<u32, u32>) -> Result<()> {
        let mut rekeyed = BTreeMap::new();
        for (old, io) in &self.page_server_io {
            if let Some(new) = old_to_new.get(old)
                && rekeyed.insert(*new, io.clone()).is_some()
            {
                return Err(invalid_data());
            }
        }
        self.page_server_io = rekeyed;
        Ok(())
    }

    fn redact(&mut self, _plan: &PortablePlan, policy: &PlanPolicy) -> Result<()> {
        self.page_server_io.retain(|_, io| io.is_valid());
        self.current_type_schema =
            self.current_type_schema.take().filter(|schema| schema.may_publish(policy.grammar()));
        Ok(())
    }
}
