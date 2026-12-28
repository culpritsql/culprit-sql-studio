use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    EngineId, Error, PlanPolicy, Result,
    plan::{NativePlanFacts, PortablePlan},
    t,
};
use serde::{Deserialize, Deserializer, Serialize, de};
use ts_rs::TS;

/// Native DocDB work; requests, operations and storage rows are different from PostgreSQL pages or SQL result rows.
/// Timings can overlap and must not be turned into exclusive shares of execution time.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct DocdbMetrics {
    pub read_requests: Option<f64>,
    pub write_requests: Option<f64>,
    pub read_operations: Option<f64>,
    pub write_operations: Option<f64>,
    pub rows_scanned: Option<f64>,
    pub rows_returned: Option<f64>,
    pub read_ms: Option<f64>,
    pub write_ms: Option<f64>,
    pub wait_ms: Option<f64>,
    pub catalog_ms: Option<f64>,
    pub retries: Option<f64>,
    pub conflict_retries: Option<f64>,
    pub read_restarts: Option<f64>,
    pub obsolete_rows_scanned: Option<f64>,
    pub seeks: Option<f64>,
    pub nexts: Option<f64>,
    pub prevs: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct YugabytePlanFacts {
    /// Measurements for the whole execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub docdb: Option<DocdbMetrics>,
    /// Native per-loop measurements keyed by the associated operator's ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "decode_node_map")]
    #[ts(as = "Option<BTreeMap<String, DocdbMetrics>>", optional)]
    pub nodes: BTreeMap<u32, DocdbMetrics>,
}

impl NativePlanFacts for YugabytePlanFacts {
    fn owner(&self) -> &'static EngineId {
        crate::PLAN_POLICY.id
    }

    fn is_empty(&self) -> bool {
        self.docdb.is_none() && self.nodes.is_empty()
    }

    fn validate(&self, plan: &PortablePlan) -> Result<()> {
        if plan.engine != crate::ID || self.is_empty() {
            return Err(invalid());
        }
        let mut pending = vec![&plan.root];
        let mut ids = BTreeSet::new();
        while let Some(node) = pending.pop() {
            if !ids.insert(node.id) {
                return Err(invalid());
            }
            pending.extend(&node.children);
        }
        if self.nodes.keys().all(|id| ids.contains(id)) { Ok(()) } else { Err(invalid()) }
    }

    fn rekey_nodes(&mut self, old_to_new: &BTreeMap<u32, u32>) -> Result<()> {
        let mut replacement = BTreeMap::new();
        for (old, measurements) in &self.nodes {
            if let Some(new) = old_to_new.get(old)
                && replacement.insert(*new, measurements.clone()).is_some()
            {
                return Err(invalid());
            }
        }
        self.nodes = replacement;
        Ok(())
    }

    fn redact(&mut self, plan: &PortablePlan, policy: &PlanPolicy) -> Result<()> {
        if policy.id() != crate::ID {
            return Err(invalid());
        }
        // Both populations contain numbers only.
        self.validate(plan)
    }

    fn claim_portable_owners(
        plan: &PortablePlan,
        visitor: &mut culprit_model::OwnerVisitor<'_, EngineId>,
    ) -> culprit_model::OwnerWalkResult {
        super::claim_portable_plan(&plan.producer_fields(), visitor)
    }
}

fn invalid() -> Error {
    Error::invalid(t!("collection.invalid_source"))
}

fn decode_node_map<'de, D: Deserializer<'de>>(input: D) -> std::result::Result<BTreeMap<u32, DocdbMetrics>, D::Error> {
    struct Nodes;

    impl<'de> de::Visitor<'de> for Nodes {
        type Value = BTreeMap<u32, DocdbMetrics>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a map of unique decimal operator IDs")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut source: A) -> std::result::Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            while let Some(key) = source.next_key::<String>()? {
                let id = key
                    .parse::<u32>()
                    .ok()
                    .filter(|id| id.to_string() == key)
                    .ok_or_else(|| de::Error::custom("invalid native operator ID"))?;
                match entries.entry(id) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(source.next_value()?);
                    }
                    std::collections::btree_map::Entry::Occupied(_) => {
                        return Err(de::Error::custom("duplicate native operator ID"));
                    }
                }
            }
            Ok(entries)
        }
    }

    input.deserialize_map(Nodes)
}
