//! Source-declared execution populations are distinct from physical compute members and routing preferences.
mod snapshots;
pub use snapshots::{PopulationAcquisition, PopulationSnapshots};

pub use culprit_model::workload::{
    MAX_RUNTIME_POPULATIONS, RuntimePopulation, RuntimePopulationCatalog, RuntimePopulationMembership,
};

pub use culprit_protocol::runtime_population::{
    NativeRuntimePopulation, NativeRuntimePopulationCatalog, RuntimePopulationProperties,
};
