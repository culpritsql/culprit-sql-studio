//! Each scan sample retains the clock bounds of its own native read.
use crate::operations::{persistent_versions::MssqlPersistentVersionStore, transactions::MssqlCleanupHorizon};

pub const CLEANUP_CAPTURE_SOURCE: &str = "mssql-cleanup";
pub const CLEANUP_HORIZON_OBSERVATION_KEY: &str = "oldest-cleanup-transaction";
pub const PERSISTENT_VERSION_STORE_OBSERVATION_KEY: &str = "persistent-version-store";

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

pub enum CleanupRow {
    Horizon(MssqlCleanupHorizon),
    Tempdb(culprit_model::native_counters::NativeCounterSample),
    Persistent(Box<MssqlPersistentVersionStore>),
}
impl CleanupRow {
    pub fn complete_scope(&self, database_wide: bool) -> bool {
        match self {
            Self::Horizon(sample) => database_wide && sample.oldest_unattributed_versioning.is_none(),
            Self::Tempdb(_) | Self::Persistent(_) => true,
        }
    }
}

pub struct CleanupRead {
    pub context: culprit_protocol::NativeReadContext,
    pub sources: Vec<culprit_model::StateSourceCoverage>,
    pub observations: Vec<CleanupRow>,
}
