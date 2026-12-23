//! Bind file-backed recovery to the admitted native manifest and diagnostic policy.
use super::object_store::NativeRecovery;
use culprit_collector_host::file_store;

pub use file_store::FileOwnership;
pub type FileRecoveryStore = file_store::FileRecoveryStore<NativeRecovery>;
