//! Normalized execution populations and their source-declared membership.
use crate::{NativeIdentity, ObservationBounds, i18n::Message};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

pub const MAX_RUNTIME_POPULATIONS: usize = 128;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct RuntimePopulation {
    /// The selected source owns the native identifier and qualifiers. A role label cannot choose this identity.
    pub identity: NativeIdentity,
    pub label: Message,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct RuntimePopulationCatalog {
    pub source: String,
    pub membership: RuntimePopulationMembership,
    /// False only when the source positively established that its native statistics have no population dimension.
    pub partitioned: bool,
    /// Observed alternatives need a selection before this source can produce one comparable scan workload.
    pub requires_selection: bool,
    pub populations: Vec<RuntimePopulation>,
}

/// A bounded runtime result establishes only identities actually observed in its native measurement window.
/// It never establishes a replica role, a physical member, or the absence of another execution population.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum RuntimePopulationMembership {
    NativeCatalog,
    ObservedWindow { from: crate::UtcInstant, until: crate::UtcInstant },
}
impl RuntimePopulationMembership {
    pub fn is_valid(&self) -> bool {
        match self {
            Self::NativeCatalog => true,
            Self::ObservedWindow { from, until } => ObservationBounds::new(from.as_str(), until.as_str())
                .is_some_and(|bounds| bounds.has_positive_duration()),
        }
    }
    pub fn matches_window(&self, from: Option<&str>, until: Option<&str>) -> bool {
        match self {
            Self::NativeCatalog => true,
            Self::ObservedWindow { from: expected_from, until: expected_until } => {
                self.is_valid() && from == Some(expected_from.as_str()) && until == Some(expected_until.as_str())
            }
        }
    }
}

impl RuntimePopulationCatalog {
    pub fn is_valid(&self) -> bool {
        valid_catalog(
            &self.source,
            &self.membership,
            self.partitioned,
            self.requires_selection,
            self.populations.iter().map(|population| &population.identity),
        )
    }

    /// Positive membership alone does not establish complete history coverage or the absence of another group.
    pub fn contains(&self, identity: &NativeIdentity) -> bool {
        self.is_valid()
            && identity.is_valid()
            && self.populations.iter().any(|population| &population.identity == identity)
    }

    /// Positive bounded membership does not establish complete replica/history coverage or absence.
    pub fn has_complete_membership(&self) -> bool {
        self.is_valid() && self.membership == RuntimePopulationMembership::NativeCatalog
    }
}

pub fn valid_catalog<'a>(
    source: &str,
    membership: &RuntimePopulationMembership,
    partitioned: bool,
    requires_selection: bool,
    populations: impl ExactSizeIterator<Item = &'a NativeIdentity>,
) -> bool {
    let count = populations.len();
    if source.trim().is_empty()
        || source.len() > 512
        || source.chars().any(char::is_control)
        || count > MAX_RUNTIME_POPULATIONS
        || !membership.is_valid()
        || matches!(membership, RuntimePopulationMembership::ObservedWindow { .. }) && (!partitioned || count == 0)
        || !partitioned && (count != 0 || requires_selection)
        || requires_selection && count == 0
    {
        return false;
    }
    let mut identities = BTreeSet::new();
    populations.into_iter().all(|identity| identity.is_valid() && identities.insert(identity))
}
