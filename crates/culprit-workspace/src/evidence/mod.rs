//! Source-free workspace composition of the warehouse reader and retained replay.
pub mod capture;
pub use culprit_core::warehouse_projection::replay::*;
pub use culprit_warehouse::evidence::{
    Analysis, EvidenceConfig, EvidenceRecoveryProvider, EvidenceStoreConfig, EvidenceStoreProvider, recovery, stores,
};

mod mssql;
pub use mssql::{RetainedBaseline, RetainedDefinition};

pub type EvidenceRuntime = culprit_warehouse::evidence::EvidenceRuntime<BuiltinWarehouseReplay>;

pub fn builtin_runtime(roster: std::sync::Arc<culprit_model::Roster>) -> EvidenceRuntime {
    EvidenceRuntime::new(
        roster,
        BuiltinWarehouseReplay::default(),
        builtin_store_registry(),
        builtin_recovery_registry(),
    )
    .with_credential_providers(crate::credentials::profile_registry())
}

pub use culprit_store_registry::{builtin_recovery_registry, builtin_store_registry};

#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
use culprit_core::Result;
#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
use culprit_evidence::analytical::evidence::{EvidenceFamily, EvidenceReadBudget};
#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
use culprit_read::cancellation::CollectionCancellation;
#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
use std::sync::Arc;

#[cfg(all(test, feature = "store-adx", feature = "recovery-azure"))]
mod tests;
