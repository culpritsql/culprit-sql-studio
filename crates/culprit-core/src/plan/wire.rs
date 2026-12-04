//! The saved plan binds a portable tree and, at most, one native companion.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Deref,
};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, IgnoredAny},
};
use ts_rs::TS;

use crate::{EngineId, Error, Result, Roster, engine_ids as ids, telemetry::MssqlCurrentTypeSchema};

use super::{
    AnyNativePlan, ClickHousePlanFacts, MAX_PLAN_DEPTH, MssqlPlanFacts, NodeKind, PlanIndexHint, PlanKind, PlanNode,
    PlanWarning, PortablePlan, YugabytePlanFacts,
};

mod buffer;

pub const PLAN_WIRE_VERSION: u32 = 1;
const MAX_PLAN_WIRE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, TS, crate::EngineOwners)]
#[ts(type = "Plan")]
#[engine_owners(owner = Self::admission_owner, validate = Self::validate_admission_depth)]
pub struct Plan {
    plan_version: u32,
    #[serde(flatten)]
    pub(super) portable: PortablePlan,
    #[serde(skip_serializing_if = "Option::is_none")]
    native: Option<AnyNativePlan>,
}

impl Deref for Plan {
    type Target = PortablePlan;

    fn deref(&self) -> &PortablePlan {
        self.portable()
    }
}

impl Plan {
    pub fn new(portable: PortablePlan) -> Result<Self> {
        Self::from_parts(portable, None)
    }

    pub fn from_parts(portable: PortablePlan, native: Option<AnyNativePlan>) -> Result<Self> {
        let ids = node_ids(&portable.root)?;
        Self::checked_pair(portable, native, &ids)
    }

    fn checked_pair(portable: PortablePlan, native: Option<AnyNativePlan>, ids: &BTreeSet<u32>) -> Result<Self> {
        if native.as_ref().is_some_and(|facts| !facts.valid_for(&portable.engine, ids)) {
            return Err(invalid_plan());
        }
        Ok(Self { plan_version: PLAN_WIRE_VERSION, portable, native })
    }

    /// Check standalone wire structure and the selected owner without decoding the native payload.
    pub fn preflight_wire(bytes: &[u8], roster: &Roster, expected: Option<&EngineId>) -> Result<()> {
        check_wire_size(bytes.len())?;
        let shape: WireShape = with_plan_decode_stack(|| serde_json::from_slice(bytes)).map_err(|_| invalid_plan())?;
        shape.validate()?;
        if expected.is_some_and(|owner| owner != &shape.engine) {
            return Err(invalid_plan());
        }
        roster.resolve(&shape.engine)?;
        Ok(())
    }

    pub fn decode_wire(bytes: &[u8], roster: &Roster, expected: Option<&EngineId>) -> Result<Self> {
        Self::preflight_wire(bytes, roster, expected)?;
        let plan = serde_json::from_slice::<Self>(bytes).map_err(|_| invalid_plan())?;
        roster.admit_value(&plan)?;
        Ok(plan)
    }

    pub fn engine_id(&self) -> &EngineId {
        &self.portable.engine
    }

    pub fn plan_version(&self) -> u32 {
        self.plan_version
    }

    pub fn portable(&self) -> &PortablePlan {
        &self.portable
    }

    pub fn native(&self) -> Option<&AnyNativePlan> {
        self.native.as_ref()
    }

    pub fn mssql_facts(&self) -> Option<&MssqlPlanFacts> {
        match self.native()? {
            AnyNativePlan::Mssql(facts) => Some(facts),
            _ => None,
        }
    }

    pub fn yugabyte_facts(&self) -> Option<&YugabytePlanFacts> {
        match self.native()? {
            AnyNativePlan::Yugabyte(facts) => Some(facts),
            _ => None,
        }
    }

    pub fn clickhouse_facts(&self) -> Option<&ClickHousePlanFacts> {
        match self.native()? {
            AnyNativePlan::ClickHouse(facts) => Some(facts),
            _ => None,
        }
    }

    pub fn set_native(&mut self, native: Option<AnyNativePlan>) -> Result<()> {
        if let Some(facts) = &native
            && !facts.valid_for(self.engine_id(), &node_ids(&self.root)?)
        {
            return Err(invalid_plan());
        }
        self.native = native;
        Ok(())
    }

    pub fn set_current_type_schema(&mut self, schema: Option<Box<MssqlCurrentTypeSchema>>) -> Result<()> {
        if *self.engine_id() != ids::MSSQL {
            return Err(invalid_plan());
        }
        let mut facts = self.mssql_facts().cloned().unwrap_or_default();
        facts.current_type_schema = schema;
        let attachment = AnyNativePlan::Mssql(facts);
        self.set_native((!attachment.is_empty()).then_some(attachment))
    }

    /// Edit nonstructural portable data without separating existing native evidence from its nodes.
    pub fn edit_portable(&mut self, edit: impl FnOnce(&mut PortablePlan) -> Result<()>) -> Result<()> {
        let mut changed = self.portable.clone();
        edit(&mut changed)?;
        if changed.engine != self.portable.engine || tree_identity(&changed.root) != tree_identity(&self.root) {
            return Err(invalid_plan());
        }
        self.portable = changed;
        Ok(())
    }

    /// Replace or renumber the tree. The replacement carries its new IDs and the map names surviving old IDs.
    /// Existing references embedded in its node facts use old IDs and are rekeyed here.
    pub fn replace_tree(&mut self, mut root: PlanNode, old_to_new: &BTreeMap<u32, u32>) -> Result<()> {
        let old_nodes = node_ids(&self.root)?;
        let new_nodes = node_ids(&root)?;
        let mut mapped = BTreeSet::new();
        if !old_to_new
            .iter()
            .all(|(old, new)| old_nodes.contains(old) && new_nodes.contains(new) && mapped.insert(*new))
        {
            return Err(invalid_plan());
        }

        let old_tree = tree_identity(&self.root);
        let new_tree = tree_identity(&root);
        let graph_preserved = old_tree.len() == new_tree.len()
            && old_tree
                .iter()
                .zip(&new_tree)
                .all(|(old, new)| old.1 == new.1 && old_to_new.get(&old.0) == Some(&new.0));
        let mut native = self.native.clone();
        if let Some(facts) = &mut native {
            facts.rekey(old_to_new, graph_preserved);
        }
        native = native.filter(|facts| !facts.is_empty());
        if native.as_ref().is_some_and(|facts| !facts.valid_for(self.engine_id(), &new_nodes)) {
            return Err(invalid_plan());
        }

        rekey_node_links(&mut root, old_to_new);
        if let Some(parameters) = &mut self.portable.facts.parameter_context {
            parameters.uses.retain_mut(|usage| {
                let Some(id) = old_to_new.get(&usage.node_id) else { return false };
                usage.node_id = *id;
                true
            });
            parameters.uses.sort_by_key(|usage| usage.node_id);
        }
        self.portable.root = root;
        self.portable.insights = None;
        self.portable.view = None;
        self.native = native;
        Ok(())
    }
}

/// The fields checked without running any payload decoder. The full portable body is decoded in `WirePlan`.
#[derive(Deserialize)]
#[allow(dead_code, reason = "Serde validates the required neutral plan fields before admission")]
struct WireShape {
    plan_version: u32,
    engine: EngineId,
    kind: PlanKind,
    total_cost: f64,
    root: WireNode,
    warnings: Vec<PlanWarning>,
    index_hints: Vec<PlanIndexHint>,
    props: crate::model::Properties,
    facts: BTreeMap<String, IgnoredAny>,
    #[serde(default, deserialize_with = "present")]
    native: Option<NativeEnvelope<BTreeMap<String, IgnoredAny>>>,
}

#[derive(Deserialize)]
#[allow(dead_code, reason = "Serde validates the neutral operator fields before admission")]
struct WireNode {
    id: u32,
    op: String,
    kind: NodeKind,
    #[serde(default)]
    names: crate::PlanNodeNames,
    facts: BTreeMap<String, IgnoredAny>,
    children: Vec<Self>,
}

impl WireShape {
    fn validate(&self) -> Result<()> {
        validate_header(self.plan_version, &self.engine, self.native.as_ref().map(|facts| &facts.engine))?;
        let mut pending = vec![(&self.root, 1)];
        let mut ids = BTreeSet::new();
        while let Some((node, depth)) = pending.pop() {
            if depth > MAX_PLAN_DEPTH {
                return Err(super::too_deep());
            }
            if !ids.insert(node.id) {
                return Err(invalid_plan());
            }
            pending.extend(node.children.iter().map(|child| (child, depth + 1)));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeEnvelope<T> {
    engine: EngineId,
    facts: T,
}

#[derive(Deserialize)]
struct WirePlan {
    plan_version: u32,
    #[serde(flatten)]
    portable: PortablePlan,
    #[serde(default, deserialize_with = "present")]
    native: Option<NativeEnvelope<buffer::NativeFacts>>,
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(input: D) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

impl<'de> Deserialize<'de> for Plan {
    fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        with_plan_decode_stack(|| {
            let wire = WirePlan::deserialize(input)?;
            validate_header(wire.plan_version, &wire.portable.engine, wire.native.as_ref().map(|facts| &facts.engine))
                .map_err(de::Error::custom)?;
            let ids = node_ids(&wire.portable.root).map_err(de::Error::custom)?;
            let native = wire.native.map(NativeEnvelope::decode).transpose().map_err(de::Error::custom)?;
            Self::checked_pair(wire.portable, native, &ids).map_err(de::Error::custom)
        })
    }
}

impl NativeEnvelope<buffer::NativeFacts> {
    fn decode(self) -> Result<AnyNativePlan> {
        let facts = self.facts.into_json();
        let decoded = if self.engine == ids::MSSQL {
            serde_json::from_value(facts).map(AnyNativePlan::Mssql)
        } else if self.engine == ids::YUGABYTE {
            serde_json::from_value(facts).map(AnyNativePlan::Yugabyte)
        } else if self.engine == ids::CLICKHOUSE {
            serde_json::from_value(facts).map(AnyNativePlan::ClickHouse)
        } else {
            return Err(invalid_plan());
        };
        decoded.map_err(|_| invalid_plan())
    }
}

fn validate_header(version: u32, engine: &EngineId, native: Option<&EngineId>) -> Result<()> {
    if version != PLAN_WIRE_VERSION
        || native.is_some_and(|owner| {
            owner != engine || (*owner != ids::MSSQL && *owner != ids::YUGABYTE && *owner != ids::CLICKHOUSE)
        })
    {
        return Err(invalid_plan());
    }
    Ok(())
}

fn check_wire_size(bytes: usize) -> Result<()> {
    if bytes > MAX_PLAN_WIRE_BYTES {
        return Err(Error::invalid(crate::t!("engine.plans.too_large", size = (bytes / (1024 * 1024)).to_string())));
    }
    Ok(())
}

fn with_plan_decode_stack<T>(decode: impl FnOnce() -> T) -> T {
    #[cfg(not(target_family = "wasm"))]
    {
        const RED_ZONE_BYTES: usize = 512 * 1024;
        const SEGMENT_BYTES: usize = include!("decode_stack_mib.txt") * 1024 * 1024;
        stacker::maybe_grow(RED_ZONE_BYTES, SEGMENT_BYTES, decode)
    }
    #[cfg(target_family = "wasm")]
    decode()
}

fn tree_identity(root: &PlanNode) -> Vec<(u32, usize)> {
    let mut pending = vec![root];
    let mut identity = Vec::new();
    while let Some(node) = pending.pop() {
        identity.push((node.id, node.children.len()));
        pending.extend(node.children.iter().rev());
    }
    identity
}

fn node_ids(root: &PlanNode) -> Result<BTreeSet<u32>> {
    let mut ids = BTreeSet::new();
    for (id, _) in tree_identity(root) {
        if !ids.insert(id) {
            return Err(invalid_plan());
        }
    }
    Ok(ids)
}

fn rekey_node_links(root: &mut PlanNode, old_to_new: &BTreeMap<u32, u32>) {
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        node.facts.hash_build_input = node
            .facts
            .hash_build_input
            .and_then(|id| old_to_new.get(&id).copied())
            .filter(|id| node.children.iter().any(|child| child.id == *id));
        pending.extend(&mut node.children);
    }
}

fn invalid_plan() -> Error {
    Error::invalid(crate::t!("collection.invalid_source"))
}

#[cfg(test)]
mod tests;
