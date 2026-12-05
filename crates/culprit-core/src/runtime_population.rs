//! Source-declared execution populations are distinct from physical compute members and routing preferences.
use culprit_model::NativeIdentity;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;
mod snapshots;
pub use snapshots::{PopulationAcquisition, PopulationSnapshots};

pub use culprit_model::workload::{
    MAX_RUNTIME_POPULATIONS, RuntimePopulation, RuntimePopulationCatalog, RuntimePopulationMembership,
};

const MAX_POPULATION_METADATA_BYTES: usize = 256 * 1024;

/// Source metadata retained with history. Display messages are deliberately separate from these native facts.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct NativeRuntimePopulation {
    pub identity: NativeIdentity,
    pub native_properties: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct NativeRuntimePopulationCatalog {
    pub source: String,
    pub membership: RuntimePopulationMembership,
    pub partitioned: bool,
    pub requires_selection: bool,
    pub populations: Vec<NativeRuntimePopulation>,
}

/// Native properties keyed by the original position in the normalized population catalog.
pub type RuntimePopulationProperties = BTreeMap<usize, BTreeMap<String, String>>;

impl NativeRuntimePopulationCatalog {
    /// Rebuild the retained native record from the paired catalog and its position-bound properties.
    pub fn from_catalog(
        catalog: &RuntimePopulationCatalog,
        properties: &RuntimePopulationProperties,
    ) -> crate::Result<Self> {
        if !catalog.is_valid()
            || properties.keys().any(|position| *position >= catalog.populations.len())
            || !valid_properties(properties.values())
        {
            return Err(crate::telemetry::CollectionStop::InvalidPage.error());
        }
        Ok(Self {
            source: catalog.source.clone(),
            membership: catalog.membership.clone(),
            partitioned: catalog.partitioned,
            requires_selection: catalog.requires_selection,
            populations: catalog
                .populations
                .iter()
                .enumerate()
                .map(|(position, population)| NativeRuntimePopulation {
                    identity: population.identity.clone(),
                    native_properties: properties.get(&position).cloned().unwrap_or_default(),
                })
                .collect(),
        })
    }

    pub fn is_valid(&self) -> bool {
        culprit_model::workload::valid_catalog(
            &self.source,
            &self.membership,
            self.partitioned,
            self.requires_selection,
            self.populations.iter().map(|population| &population.identity),
        ) && valid_properties(self.populations.iter().map(|population| &population.native_properties))
    }

    pub fn has_complete_membership(&self) -> bool {
        self.is_valid() && self.membership == RuntimePopulationMembership::NativeCatalog
    }
}

fn valid_properties<'a>(properties: impl Iterator<Item = &'a BTreeMap<String, String>>) -> bool {
    let mut metadata_bytes = 0;
    for properties in properties {
        if properties.len() > 32 {
            return false;
        }
        for (key, value) in properties {
            metadata_bytes += key.len() + value.len();
            if key.is_empty()
                || key.len() > 128
                || key.chars().any(char::is_control)
                || value.len() > 16 * 1024
                || metadata_bytes > MAX_POPULATION_METADATA_BYTES
            {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests;
