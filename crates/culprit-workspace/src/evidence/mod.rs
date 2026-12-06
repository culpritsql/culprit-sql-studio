//! Source-free workspace composition of the warehouse reader and retained replay.
pub use culprit_core::warehouse_projection::replay::*;
pub use culprit_warehouse::evidence::{
    Analysis, EvidenceConfig, EvidenceRecoveryProvider, EvidenceStoreConfig, EvidenceStoreProvider, stores,
};

mod mssql;
pub use mssql::{RetainedBaseline, RetainedDefinition};

pub type EvidenceRuntime = culprit_warehouse::evidence::EvidenceRuntime<BuiltinWarehouseReplay>;

pub fn builtin_runtime(roster: std::sync::Arc<culprit_model::Roster>) -> EvidenceRuntime {
    EvidenceRuntime::new(roster, BuiltinWarehouseReplay::default(), builtin_store_registry())
}

pub fn builtin_store_registry() -> stores::StoreRegistry {
    macro_rules! read_providers {
        ($($kind:ident, $read:literal, $write:literal, $adapter:ident, $options:ty;)+) => {
            vec![$(
                #[cfg(feature = $read)]
                std::sync::Arc::new($adapter::READ),
            )+]
        };
    }
    let providers: Vec<std::sync::Arc<dyn EvidenceStoreProvider>> =
        crate::store_registry::registered_stores!(read_providers);
    let mut registry = stores::StoreRegistry::default();
    for provider in providers {
        registry.register(provider).expect("built-in store kinds are valid and unique");
    }
    registry
}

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
