//! Each scan sample retains the clock bounds of its own native read.
use crate::operations::{persistent_versions::MssqlPersistentVersionStore, transactions::MssqlCleanupHorizon};
use culprit_model::coverage::{SourcePart, WhyPartial};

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
    /// A transaction whose database the server doesn't name can be the oldest one of this database.
    pub fn part(&self) -> Option<SourcePart> {
        match self {
            Self::Horizon(sample) if sample.oldest_unattributed_versioning.is_some() => {
                Some(SourcePart::Because(WhyPartial::UnknownDatabase))
            }
            Self::Horizon(_) | Self::Tempdb(_) | Self::Persistent(_) => None,
        }
    }

    /// Without the right to see everybody's transactions, an older one of another login can be missing.
    pub fn is_of_everybody(&self, database_wide: bool) -> bool {
        database_wide || !matches!(self, Self::Horizon(_))
    }
}

pub struct CleanupRead {
    pub context: culprit_protocol::NativeReadContext,
    pub sources: Vec<culprit_model::StateSourceCoverage>,
    pub observations: Vec<CleanupRow>,
}
