//! Interpretation of database-qualified version-store and cleanup transaction reads.
use culprit_model::Metric;
mod persistent_versions;
mod transactions;
pub use persistent_versions::{VersionStoreReading, version_store};
pub use transactions::{TransactionReading, transactions};

pub enum VersionStoreMechanism {
    PersistentVersionStore,
    SecondaryLowWatermark,
    OldestActiveTransaction,
    LongSnapshotScan,
    OnlineIndexRebuild,
    OldestAbortedTransaction,
}

pub enum TransactionMechanism {
    ConfirmedDatabaseTransaction,
    UnattributedVersioning,
}

pub struct CleanupWords<Mechanism> {
    pub mechanisms: Vec<Mechanism>,
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
    pub investigation: String,
    pub verify: String,
}
