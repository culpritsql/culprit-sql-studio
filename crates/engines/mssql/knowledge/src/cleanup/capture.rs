//! Each scan sample retains the clock bounds of its own native read.
use crate::operations::{persistent_versions::MssqlPersistentVersionStore, transactions::MssqlCleanupHorizon};

pub struct CleanupSample<T> {
    pub observed_from: String,
    pub observed_until: String,
    pub value: T,
}

#[derive(Default)]
pub struct ScanCleanup {
    pub persistent_versions: Option<CleanupSample<MssqlPersistentVersionStore>>,
    pub transactions: Option<CleanupSample<MssqlCleanupHorizon>>,
}
