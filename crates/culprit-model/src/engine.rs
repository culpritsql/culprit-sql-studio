//! Saved engine identity and a roster-issued policy handle.

use crate::{EngineFacts, GrammarProfile, PlanPolicy, Profile};
use serde::{Deserialize, Serialize};
use std::{
    borrow::{Borrow, Cow},
    fmt,
    hash::{Hash, Hasher},
};
use ts_rs::TS;

/// The saved wire identity. Decoding a tag does not admit its engine.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[serde(transparent)]
// The roster owns this declaration. Keep the type reference free of an automatic export test.
#[ts(rename = "Engine", type = "Engine")]
pub struct EngineId(Cow<'static, str>);

impl EngineId {
    pub const fn from_static(tag: &'static str) -> Self {
        Self(Cow::Borrowed(tag))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for EngineId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for EngineId {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for EngineId {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.as_str())
    }
}

/// An admitted policy. Only a roster can issue a handle to an installed profile.
#[derive(Clone, Copy)]
pub struct Engine(&'static Profile);

pub type ResolvedEngine = Engine;

impl Engine {
    pub(crate) const fn from_profile(profile: &'static Profile) -> Self {
        Self(profile)
    }

    pub fn id(&self) -> EngineId {
        self.0.id.clone()
    }

    pub(crate) fn has_tag(&self, tag: &str) -> bool {
        self.0.id.as_str() == tag
    }

    pub fn spec(&self) -> &'static Profile {
        #[cfg(feature = "test-support")]
        crate::lookup_observer::profile();
        self.0
    }

    pub fn plan_policy(&self) -> PlanPolicy {
        let profile = self.spec();
        PlanPolicy {
            id: profile.id,
            plan: profile.plan,
            label: profile.label(),
            native_plan_extension: profile.native_plan_extension(),
            preserves_generated_index_name_case: profile.preserves_generated_index_name_case(),
            requires_sharding_for_index_catalog: profile.requires_sharding_for_index_catalog(),
            grammar: profile.grammar,
            system_databases: profile.system_databases(),
            products: profile.products,
            read_unit: profile.reporting.statement_metrics.reads,
            read_per_run_key: profile.reporting.statement_metrics.reads_label,
            monitoring_markers: profile.monitoring_markers(),
            monitoring_prefixes: profile.monitoring_prefixes(),
            monitoring_relation_prefix: profile.monitoring_relation_prefix(),
            monitoring_relations: profile.unqualified_monitoring_relations(),
        }
    }

    pub fn label(&self) -> &'static str {
        self.spec().label()
    }

    pub fn grammar(&self) -> &'static GrammarProfile {
        self.spec().grammar()
    }

    pub fn facts(&self) -> EngineFacts {
        crate::engine_facts::build_engine_facts(self.spec())
    }

    pub fn abilities(&self) -> crate::EngineAbilities {
        self.spec().abilities()
    }

    pub fn has_server(&self) -> bool {
        self.abilities().sessions
    }

    pub fn dialect(&self) -> &'static dyn crate::Dialect {
        self.spec().dialect()
    }

    pub fn read_safety(&self) -> &'static crate::ReadSafetyProfile {
        self.spec().read_safety()
    }

    pub fn network_port(&self, explicit: Option<u16>) -> crate::Result<u16> {
        explicit.or_else(|| self.spec().default_port()).ok_or_else(|| {
            crate::Error::new(crate::ErrorCode::Unsupported, crate::t!("core.connection.network_port_unavailable"))
        })
    }

    pub fn refused(&self, ability: crate::Ability) -> crate::Error {
        crate::engine_facts::refusal_error(self.spec(), ability)
    }

    pub fn tables_dataset_proves_statistics_coverage(&self) -> bool {
        self.spec().catalog.tables_dataset_proves_statistics_coverage
    }

    pub fn replica_table_write_counters_unavailable(&self) -> bool {
        self.spec().reporting.replica_table_write_counters_unavailable
    }
}

impl PartialEq for Engine {
    fn eq(&self, other: &Self) -> bool {
        self.0.id == other.0.id
    }
}

impl Eq for Engine {}

impl Hash for Engine {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.id.hash(state);
    }
}

impl fmt::Display for Engine {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.label())
    }
}

impl fmt::Debug for Engine {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.0.debug_name)
    }
}

impl crate::EngineOwners<EngineId> for EngineId {
    fn visit_engine_owners(&self, visitor: &mut crate::OwnerVisitor<'_, EngineId>) -> crate::OwnerWalkResult {
        visitor.claim(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A second applicable impl makes inference ambiguous if the handle gains a prohibited trait.
    macro_rules! assert_not_implemented {
        ($trait:path) => {
            const _: fn() = || {
                trait Probe<Marker> {
                    fn check() {}
                }
                impl<T: ?Sized> Probe<()> for T {}
                impl<T: ?Sized + $trait> Probe<u8> for T {}
                let _ = <Engine as Probe<_>>::check;
            };
        };
    }

    assert_not_implemented!(serde::Serialize);
    assert_not_implemented!(serde::de::DeserializeOwned);
    assert_not_implemented!(PartialOrd);
    assert_not_implemented!(Ord);

    #[test]
    fn decoded_ids_keep_the_exact_wire_tag_without_admitting_it() {
        let id = EngineId::from_static("fixture-owner");
        let decoded: EngineId = serde_json::from_str(r#""fixture-owner""#).unwrap();
        assert_eq!(decoded, id);
        assert_eq!(serde_json::to_string(&decoded).unwrap(), r#""fixture-owner""#);
        let other: EngineId = serde_json::from_str(r#""Fixture-Owner""#).unwrap();
        assert_ne!(other, decoded);
        assert!(serde_json::from_str::<EngineId>("17").is_err());
        let config = ts_rs::Config::new();
        assert_eq!(EngineId::name(&config), "Engine");
    }
}
