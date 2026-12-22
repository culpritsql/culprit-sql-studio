//! The saved plan binds a portable tree and, at most, one native companion.

use std::{
    borrow::Borrow,
    collections::{BTreeMap, BTreeSet},
    ops::Deref,
};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, IgnoredAny},
    ser::SerializeStruct,
};
use ts_rs::TS;

use crate::{
    EngineId, EngineOwners, Error, OwnerVisitor, OwnerWalkResult, PlanPolicy, ResolveResult, Result, Roster, format,
};

use super::{
    MAX_PLAN_DEPTH, NativePlanFacts, NodeKind, PlanFacts, PlanIndexHint, PlanKind, PlanNode, PlanWarning, PortablePlan,
};

use super::buffer;

pub const PLAN_WIRE_VERSION: u32 = 1;

#[derive(Clone, Debug, TS, EngineOwners)]
#[engine_owners(api = crate, attachment = Self::claimed_owner, validate = Self::validate_owner_walk)]
#[ts(rename = "Plan", type = "Plan", concrete(F = super::NoNativePlanFacts))]
pub struct PlanWire<F: NativePlanFacts> {
    plan_version: u32,
    portable: PortablePlan,
    native: Option<F>,
}

impl<F: NativePlanFacts> Serialize for PlanWire<F> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a, F: NativePlanFacts> {
            plan_version: u32,
            #[serde(flatten)]
            portable: &'a PortablePlan,
            #[serde(skip_serializing_if = "Option::is_none", serialize_with = "serialize_native")]
            native: &'a Option<F>,
        }
        crate::advice_sql::with_engine_presentation(&self.portable.engine, || {
            Wire { plan_version: self.plan_version, portable: &self.portable, native: &self.native }
                .serialize(serializer)
        })
    }
}

/// Caller-supplied plan input without advice text (`diff_plans`, `export_plan`, `diffPlansJson`, `exportPlanJson`).
///
/// Discards any caller-supplied `insights` or `view` fields during deserialization so front doors
/// never accept presented string advice text as saved wire form and always re-derive insights from plan facts.
#[derive(Clone, Debug)]
pub struct PlanInputWire<F: NativePlanFacts>(PlanWire<F>);

impl<F: NativePlanFacts> PlanInputWire<F> {
    pub fn into_plan(self) -> PlanWire<F> {
        self.0
    }
}

fn serialize_native<F: NativePlanFacts, S: Serializer>(
    native: &Option<F>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    let Some(facts) = native else { return serializer.serialize_none() };
    if F::WIRE_TAGGED {
        return facts.serialize(serializer);
    }
    let mut envelope = serializer.serialize_struct("NativeEnvelope", 2)?;
    envelope.serialize_field("engine", facts.owner())?;
    envelope.serialize_field("facts", facts)?;
    envelope.end()
}

impl<F: NativePlanFacts> Deref for PlanWire<F> {
    type Target = PortablePlan;

    fn deref(&self) -> &PortablePlan {
        self.portable()
    }
}

impl<F: NativePlanFacts> PlanWire<F> {
    pub fn new(portable: PortablePlan) -> Result<Self> {
        Self::from_parts(portable, None)
    }

    pub fn from_parts(portable: PortablePlan, native: Option<F>) -> Result<Self> {
        Self::from_tree(portable, || Ok(native))
    }

    /// Admit a paired saved plan without copying its tree or native companion.
    pub fn validate_parts(portable: &PortablePlan, native: Option<&F>) -> Result<()> {
        Self::checked_native(portable, || Ok(native)).map(|_| ())
    }

    fn from_tree(portable: PortablePlan, decode_native: impl FnOnce() -> Result<Option<F>>) -> Result<Self> {
        let native = Self::checked_native(&portable, decode_native)?;
        Ok(Self { plan_version: PLAN_WIRE_VERSION, portable, native })
    }

    /// Reject ambiguous node references before invoking a native companion decoder.
    /// Both borrowed validation and materialization then run the same owner checks in order.
    fn checked_native<N: Borrow<F>>(
        portable: &PortablePlan,
        decode_native: impl FnOnce() -> Result<Option<N>>,
    ) -> Result<Option<N>> {
        node_ids(&portable.root)?;
        let native = decode_native()?;
        F::validate_portable(portable)?;
        validate_native::<F>(portable, native.as_ref().map(Borrow::borrow))?;
        Ok(native)
    }

    pub fn preflight_wire(bytes: &[u8], admission: &dyn PlanAdmission, expected: Option<&EngineId>) -> Result<()> {
        WireShape::new(bytes, WireDepth::Saved)?.admit(admission, expected)
    }

    pub fn decode_wire(bytes: &[u8], admission: &dyn PlanAdmission, expected: Option<&EngineId>) -> Result<Self> {
        WireShape::new(bytes, WireDepth::Saved)?.decode_in(admission, expected)
    }

    pub fn encode_wire(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self).map_err(|_| invalid_plan())?;
        check_wire_size(bytes.len())?;
        Ok(bytes)
    }

    pub fn encode_wire_pretty(&self) -> Result<String> {
        let text = serde_json::to_string_pretty(self).map_err(|_| invalid_plan())?;
        check_wire_size(text.len())?;
        Ok(text)
    }

    pub fn engine_id(&self) -> &EngineId {
        &self.portable.engine
    }

    pub fn plan_version(&self) -> u32 {
        self.plan_version
    }

    pub fn into_parts(self) -> (PortablePlan, Option<F>) {
        (self.portable, self.native)
    }

    pub fn portable(&self) -> &PortablePlan {
        &self.portable
    }

    pub fn native(&self) -> Option<&F> {
        self.native.as_ref()
    }

    pub fn set_native(&mut self, native: Option<F>) -> Result<()> {
        validate_native(&self.portable, native.as_ref())?;
        self.native = native;
        Ok(())
    }

    pub fn redact_native(&mut self, policy: &PlanPolicy) -> Result<()> {
        if policy.id() != *self.engine_id() {
            return Err(invalid_plan());
        }
        if let Some(mut native) = self.native.clone() {
            native.redact(&self.portable, policy)?;
            self.set_native((!native.is_empty()).then_some(native))?;
        }
        Ok(())
    }

    pub fn facts_mut(&mut self) -> &mut PlanFacts {
        &mut self.portable.facts
    }

    pub fn nodes(&self) -> Vec<&PlanNode> {
        self.portable.nodes()
    }

    pub fn render_recorded_messages(&mut self) {
        self.portable.render_recorded_messages();
    }

    pub fn clear_recorded_text(&mut self) {
        self.portable.clear_recorded_text();
    }

    pub fn compute_self_costs(&mut self) {
        self.portable.compute_self_costs();
    }

    /// Edit nonstructural portable data without separating existing native evidence from its nodes.
    pub fn edit_portable(&mut self, edit: impl FnOnce(&mut PortablePlan) -> Result<()>) -> Result<()> {
        self.portable = self.checked_edit(edit)?;
        Ok(())
    }

    /// Enrich a borrowed plan in one pass. Copy the native companion only after the edited tree
    /// preserves its identity and every owner has accepted the resulting portable facts.
    pub fn project_portable(&self, edit: impl FnOnce(&mut PortablePlan) -> Result<()>) -> Result<Self> {
        let portable = self.checked_edit(edit)?;
        Ok(Self { plan_version: self.plan_version, portable, native: self.native.clone() })
    }

    fn checked_edit(&self, edit: impl FnOnce(&mut PortablePlan) -> Result<()>) -> Result<PortablePlan> {
        let mut changed = self.portable.clone();
        edit(&mut changed)?;
        if changed.engine != self.portable.engine || tree_identity(&changed.root) != tree_identity(&self.root) {
            return Err(invalid_plan());
        }
        F::validate_portable(&changed)?;
        if let Some(native) = &self.native {
            native.validate(&changed)?;
        }
        Ok(changed)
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

        let mut native = self.native.clone();
        if let Some(facts) = &mut native {
            facts.rekey_nodes(old_to_new)?;
        }
        let native = native.filter(|facts| !facts.is_empty());

        let mut changed = self.portable.clone();
        rekey_node_links(&mut root, old_to_new);
        if let Some(parameters) = &mut changed.facts.parameter_context {
            parameters.uses.retain_mut(|usage| {
                let Some(id) = old_to_new.get(&usage.node_id) else { return false };
                usage.node_id = *id;
                true
            });
            parameters.uses.sort_by_key(|usage| usage.node_id);
        }
        changed.root = root;
        changed.insights = None;
        changed.view = None;
        F::validate_portable(&changed)?;
        validate_native(&changed, native.as_ref())?;
        self.portable = changed;
        self.native = native;
        Ok(())
    }
}

impl<F: NativePlanFacts> PlanWire<F> {
    fn claimed_owner(&self) -> EngineId {
        self.engine_id().clone()
    }

    fn validate_owner_walk(&self, visitor: &mut OwnerVisitor<'_, EngineId>) -> OwnerWalkResult {
        visitor.check_depth(self.portable.fits_owner_operator_budget(visitor.remaining_depth()))?;
        F::claim_portable_owners(&self.portable, visitor)
    }
}

fn validate_native<F: NativePlanFacts>(plan: &PortablePlan, native: Option<&F>) -> Result<()> {
    if let Some(facts) = native {
        if facts.owner() != &plan.engine || facts.is_empty() {
            return Err(invalid_plan());
        }
        facts.validate(plan)?;
    }
    Ok(())
}

pub trait PlanAdmission {
    fn admit(&self, id: &EngineId) -> ResolveResult<()>;

    fn advice_fragments(&self, _id: &EngineId) -> Option<crate::AdviceFragmentSet> {
        None
    }
}

impl PlanAdmission for Roster {
    fn admit(&self, id: &EngineId) -> ResolveResult<()> {
        self.resolve(id).map(|_| ())
    }

    fn advice_fragments(&self, id: &EngineId) -> Option<crate::AdviceFragmentSet> {
        self.resolve(id).ok().map(|engine| engine.dialect().advice_fragments())
    }
}

/// Admit typed owner claims without flattening the value into serialized data.
pub fn admit_plan_owners(
    value: &(impl EngineOwners<EngineId> + ?Sized),
    admission: &dyn PlanAdmission,
) -> ResolveResult<()> {
    admit_owners(value, |id| admission.admit(id))
}

/// The same owner check at a boundary that returns a localized model error.
pub fn require_plan_owners(
    value: &(impl EngineOwners<EngineId> + ?Sized),
    admission: &dyn PlanAdmission,
) -> Result<()> {
    admit_plan_owners(value, admission).map_err(Into::into)
}

fn admit_owners(
    value: &(impl EngineOwners<EngineId> + ?Sized),
    require: impl FnMut(&EngineId) -> ResolveResult<()>,
) -> ResolveResult<()> {
    let claims = crate::roster::collect_claims(value)?;
    crate::roster::admit_claims(claims, require).map_err(Into::into)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireDepth {
    Import,
    Saved,
}

impl WireDepth {
    fn limit(self) -> usize {
        match self {
            Self::Import => MAX_PLAN_DEPTH,
            Self::Saved => usize::from(crate::engine_owners::MAX_OWNER_DEPTH) - 1,
        }
    }
}

/// Checked neutral shape and borrowed bytes. Checking the shape grants no owner admission.
pub struct WireShape<'a> {
    bytes: &'a [u8],
    engine: EngineId,
    native_owner: Option<EngineId>,
    depth: WireDepth,
    positioned: bool,
}

impl<'a> WireShape<'a> {
    pub fn new(bytes: &'a [u8], depth: WireDepth) -> Result<Self> {
        let wire = Self::structure(bytes, depth, false)?;
        wire.check_companion()?;
        Ok(wire)
    }

    /// Check a plan returned by a viewer. The transport generated the JSON, so its
    /// coordinates do not refer to the original input. Companion checks follow both shapes.
    pub fn returned(input: &'a str) -> Result<Self> {
        Self::structure(input.as_bytes(), WireDepth::Saved, false)
    }

    /// Check the wire fields before considering how the plan's owner and companion are related.
    /// For a multi-operand request, every operand can be checked before either owner is resolved.
    pub fn structure(bytes: &'a [u8], depth: WireDepth, positioned: bool) -> Result<Self> {
        check_wire_size(bytes.len())?;
        check_json_nesting(bytes)?;
        let shape: HeaderShape = decode_json(bytes, depth, positioned)?;
        shape.validate(depth)?;
        Ok(Self {
            bytes,
            engine: shape.engine,
            native_owner: shape.native.map(|facts| facts.engine),
            depth,
            positioned,
        })
    }

    pub fn check_companion(&self) -> Result<()> {
        if self.native_owner.as_ref().is_some_and(|id| id != self.engine_id()) {
            return Err(invalid_plan());
        }
        Ok(())
    }

    pub fn engine_id(&self) -> &EngineId {
        &self.engine
    }

    fn admit(&self, admission: &dyn PlanAdmission, expected: Option<&EngineId>) -> Result<()> {
        self.check_companion()?;
        if expected.is_some_and(|id| id != self.engine_id()) {
            return Err(invalid_plan());
        }
        admission.admit(self.engine_id())?;
        Ok(())
    }

    pub fn decode_in<F: NativePlanFacts>(
        self,
        admission: &dyn PlanAdmission,
        expected: Option<&EngineId>,
    ) -> Result<PlanWire<F>> {
        self.admit(admission, expected)?;
        let fragments = admission.advice_fragments(self.engine_id());
        let plan: PlanWire<F> = crate::advice_sql::with_optional_advice_fragments(fragments, || {
            decode_json(self.bytes, self.depth, self.positioned)
        })?;
        admit_owners(&plan, |id| if id == &self.engine { Ok(()) } else { admission.admit(id) })?;
        Ok(plan)
    }

    /// Decode a caller-supplied plan without accepting advice text (`insights` and `view` are ignored).
    pub fn decode_input_in<F: NativePlanFacts>(
        self,
        admission: &dyn PlanAdmission,
        expected: Option<&EngineId>,
    ) -> Result<PlanWire<F>> {
        self.admit(admission, expected)?;
        let plan = self.decode_input()?;
        admit_owners(&plan, |id| if id == &self.engine { Ok(()) } else { admission.admit(id) })?;
        Ok(plan)
    }

    /// The caller input DTO may only be read after the byte, nesting and operator bounds.
    fn decode_input<F: NativePlanFacts>(&self) -> Result<PlanWire<F>> {
        with_plan_decode_stack(|| {
            let wire: WirePlanInput = decode_json(self.bytes, self.depth, self.positioned)?;
            wire.into_plan()
        })
    }
}

/// Feed Serde only documents whose maximum nesting is bounded. A saved operator occupies an object and a
/// children array, with extra levels available to its leaf facts. This is separate from the operator budget.
fn check_json_nesting(bytes: &[u8]) -> Result<()> {
    const MAX_JSON_DEPTH: usize = 2 * crate::engine_owners::MAX_OWNER_DEPTH as usize + 64;
    let mut depth = 0usize;
    let mut string = false;
    let mut escaped = false;
    for &byte in bytes {
        if string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                string = false;
            }
        } else {
            match byte {
                b'"' => string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > MAX_JSON_DEPTH {
                        return Err(invalid_plan());
                    }
                }
                b'}' | b']' => depth = depth.checked_sub(1).ok_or_else(invalid_plan)?,
                _ => {}
            }
        }
    }
    Ok(())
}

fn decode_json<T: serde::de::DeserializeOwned>(bytes: &[u8], depth: WireDepth, positioned: bool) -> Result<T> {
    let diagnostic = |error: serde_json::Error| {
        let reason = super::json_parse_message(&error, positioned.then_some(bytes));
        match depth {
            WireDepth::Import => Error::invalid(crate::message!(
                "engine.plans.unreadable",
                format = crate::t!("engine.plans.format.culprit"),
                why = crate::message!("engine.plans.saved_json_unreadable", reason = reason),
            ))
            .with_hint(crate::t!("engine.plans.saved_json_hint")),
            WireDepth::Saved => Error::invalid(reason),
        }
    };
    with_plan_decode_stack(|| {
        let mut reader = serde_json::Deserializer::from_slice(bytes);
        reader.disable_recursion_limit();
        let value = T::deserialize(&mut reader).map_err(diagnostic)?;
        reader.end().map_err(diagnostic)?;
        Ok(value)
    })
}

/// The fields checked without running any payload decoder. The body is decoded only after admission.
#[derive(Deserialize)]
#[allow(dead_code, reason = "Serde validates the required neutral plan fields before admission")]
struct HeaderShape {
    plan_version: u32,
    engine: EngineId,
    kind: PlanKind,
    total_cost: f64,
    root: WireNode,
    warnings: Vec<PlanWarning>,
    index_hints: Vec<PlanIndexHint>,
    props: crate::Properties,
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

impl HeaderShape {
    fn validate(&self, wire_depth: WireDepth) -> Result<()> {
        if self.plan_version != PLAN_WIRE_VERSION {
            return Err(invalid_plan());
        }
        let mut pending = vec![(&self.root, 1)];
        let mut ids = BTreeSet::new();
        while let Some((node, depth)) = pending.pop() {
            if depth > wire_depth.limit() {
                return Err(match wire_depth {
                    WireDepth::Import => super::too_deep(),
                    WireDepth::Saved => crate::EngineRefusal::DepthLimit.into(),
                });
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

/// Both readers decode the same node tree directly. A flattened PortablePlan would buffer
/// every node and instantiate a second set of decoders for that intermediate representation.
/// Saved files allow future top-level fields. A viewer may return only the documented fields
/// and its presentation data cannot authorize stored advice.
macro_rules! plan_document {
    ($(#[$policy:meta])* $name:ident, $insights:ty, $retain:expr) => {
        #[derive(Deserialize)]
        $(#[$policy])*
        struct $name {
            plan_version: u32,
            engine: EngineId,
            kind: PlanKind,
            statement: Option<String>,
            total_cost: f64,
            root: PlanNode,
            warnings: Vec<PlanWarning>,
            index_hints: Vec<PlanIndexHint>,
            props: crate::Properties,
            facts: PlanFacts,
            raw: Option<std::sync::Arc<str>>,
            insights: Option<$insights>,
            #[serde(rename = "view")]
            _view: Option<IgnoredAny>,
            #[serde(default, deserialize_with = "present")]
            native: Option<NativeEnvelope<buffer::NativeFacts>>,
        }

        impl $name {
            fn into_plan<F: NativePlanFacts>(self) -> Result<PlanWire<F>> {
                let plan = PortablePlan {
                    engine: self.engine,
                    kind: self.kind,
                    statement: self.statement,
                    total_cost: self.total_cost,
                    root: self.root,
                    warnings: self.warnings,
                    index_hints: self.index_hints,
                    props: self.props,
                    facts: self.facts,
                    raw: self.raw,
                    insights: ($retain)(self.insights),
                    view: None,
                };
                admit_document(self.plan_version, plan, self.native)
            }
        }
    };
}

plan_document!(SavedPlan, super::PlanInsights, std::convert::identity);
plan_document!(
    #[serde(deny_unknown_fields)]
    WirePlanInput,
    IgnoredAny,
    |_| None
);

fn admit_document<F: NativePlanFacts>(
    version: u32,
    portable: PortablePlan,
    native: Option<NativeEnvelope<buffer::NativeFacts>>,
) -> Result<PlanWire<F>> {
    validate_header(version, &portable.engine, native.as_ref().map(|facts| &facts.engine))?;
    if portable.depth() > WireDepth::Saved.limit() {
        return Err(crate::EngineRefusal::DepthLimit.into());
    }
    PlanWire::from_tree(portable, || native.map(NativeEnvelope::decode).transpose())
}

impl<'de, F: NativePlanFacts> Deserialize<'de> for PlanInputWire<F> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        let raw = Box::<serde_json::value::RawValue>::deserialize(input)?;
        WireShape::new(raw.get().as_bytes(), WireDepth::Saved)
            .and_then(|shape| shape.decode_input())
            .map(Self)
            .map_err(de::Error::custom)
    }
}

// The native envelope may be absent. An explicit null must still go through its decoder.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(input: D) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

impl<'de, F: NativePlanFacts> Deserialize<'de> for PlanWire<F> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        with_plan_decode_stack(|| {
            let wire: SavedPlan = crate::named_fields::object(input, "a saved plan object")?;
            wire.into_plan().map_err(de::Error::custom)
        })
    }
}

impl NativeEnvelope<buffer::NativeFacts> {
    fn decode<F: NativePlanFacts>(self) -> Result<F> {
        let facts = self.facts.into_json();
        let wire = if F::WIRE_TAGGED { serde_json::json!({"engine": self.engine, "facts": facts}) } else { facts };
        serde_json::from_value(wire).map_err(|_| invalid_plan())
    }
}

fn validate_header(version: u32, engine: &EngineId, native: Option<&EngineId>) -> Result<()> {
    if version != PLAN_WIRE_VERSION || native.is_some_and(|owner| owner != engine) {
        return Err(invalid_plan());
    }
    Ok(())
}

fn check_wire_size(bytes: usize) -> Result<()> {
    if bytes > super::MAX_PLAN_BYTES {
        return Err(Error::invalid(crate::t!(
            "engine.plans.too_large",
            size = format::digits((bytes / (1024 * 1024)).to_string())
        )));
    }
    Ok(())
}

fn with_plan_decode_stack<T>(decode: impl FnOnce() -> T) -> T {
    #[cfg(not(target_family = "wasm"))]
    {
        const RED_ZONE_BYTES: usize = 512 * 1024;
        stacker::maybe_grow(RED_ZONE_BYTES, super::DECODE_STACK_BYTES, decode)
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
