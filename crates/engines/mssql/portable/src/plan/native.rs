use std::collections::BTreeMap;

use culprit_model::{
    EngineId, PlanPolicy, PlanRelationName, Result, SqlIdent,
    plan::{NativePlanFacts, NodeKind, PlanNode, PortablePlan, decode_node_map},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{MssqlCurrentTypeSchema, PlanPageServerIo, invalid_data};

/// The optimizer used this statistic when compiling the selected statement.
/// A reference without a database cannot be attributed to a local catalog entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct MssqlPlanStatistic {
    pub relation: PlanRelationName,
    pub name: SqlIdent,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[serde(deny_unknown_fields)]
#[engine_owners(fixed = crate::ID)]
#[ts(export)]
pub struct MssqlPlanFacts {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<MssqlPlanStatistic>>", optional)]
    pub statistics: Vec<MssqlPlanStatistic>,
    /// Type metadata from the current catalog at its own clock, independent of plan compilation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub current_type_schema: Option<Box<MssqlCurrentTypeSchema>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "decode_node_map")]
    #[ts(as = "Option<BTreeMap<String, PlanPageServerIo>>", optional)]
    pub page_server_io: BTreeMap<u32, PlanPageServerIo>,
    /// Nested-loop operator to its exact, directly prefetched inner lookup.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "decode_node_map")]
    #[ts(as = "Option<BTreeMap<String, u32>>", optional)]
    pub prefetched_lookups: BTreeMap<u32, u32>,
}

impl MssqlPlanFacts {
    pub(super) fn inner_lookup(join: &PlanNode) -> Option<&PlanNode> {
        let [_, inner] = join.children.as_slice() else { return None };
        (join.kind == NodeKind::Join && inner.kind == NodeKind::Lookup && inner.children.is_empty()).then_some(inner)
    }

    pub fn prefetched_relations<'a>(
        &'a self,
        plan: &'a PortablePlan,
    ) -> impl Iterator<Item = &'a culprit_model::PlanRelationName> {
        plan.nodes().into_iter().filter_map(|join| {
            let lookup = self.prefetched_lookups.get(&join.id)?;
            let inner = Self::inner_lookup(join)?;
            if inner.id != *lookup {
                return None;
            }
            inner.names.relation.as_ref()
        })
    }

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
        super::claim_portable_plan(&plan.producer_fields(), visitor)
    }

    fn owner(&self) -> &'static EngineId {
        crate::PLAN_POLICY.id
    }

    fn is_empty(&self) -> bool {
        self.statistics.is_empty()
            && self.current_type_schema.is_none()
            && self.page_server_io.is_empty()
            && self.prefetched_lookups.is_empty()
    }

    fn validate(&self, plan: &PortablePlan) -> Result<()> {
        let tree = plan.nodes();
        let count = tree.len();
        let nodes: BTreeMap<_, _> = tree.into_iter().map(|node| (node.id, node)).collect();
        if plan.engine != crate::ID
            || count != nodes.len()
            || self.is_empty()
            || self.statistics.iter().any(|statistic| statistic.relation.schema.is_none())
            || self.current_type_schema.as_ref().is_some_and(|schema| !schema.is_valid())
            || self.page_server_io.iter().any(|(id, io)| !nodes.contains_key(id) || !io.is_valid())
            || self.prefetched_lookups.iter().any(|(join, lookup)| {
                nodes.get(join).and_then(|node| Self::inner_lookup(node)).is_none_or(|inner| inner.id != *lookup)
            })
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
        let mut prefetch = BTreeMap::new();
        for (join, lookup) in &self.prefetched_lookups {
            if let (Some(&new_join), Some(&new_lookup)) = (old_to_new.get(join), old_to_new.get(lookup))
                && prefetch.insert(new_join, new_lookup).is_some()
            {
                return Err(invalid_data());
            }
        }
        self.prefetched_lookups = prefetch;
        self.page_server_io = rekeyed;
        Ok(())
    }

    fn redact(&mut self, _plan: &PortablePlan, policy: &PlanPolicy) -> Result<()> {
        // The private catalog binding must never survive without its original qualifiers.
        self.statistics.clear();
        self.page_server_io.retain(|_, io| io.is_valid());
        self.current_type_schema =
            self.current_type_schema.take().filter(|schema| schema.may_publish(policy.grammar()));
        Ok(())
    }
}
