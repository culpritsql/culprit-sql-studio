//! Interpretation of database-qualified version-store and cleanup transaction reads.

pub mod capture;
mod persistent_versions;
mod transactions;
pub use persistent_versions::{VersionStoreReading, version_store};
pub use transactions::{TransactionReading, transactions};
