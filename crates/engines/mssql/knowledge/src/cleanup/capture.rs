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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operations::transactions::MssqlCleanupTransaction;
    use culprit_model::{
        NativeActivityIdentity,
        native_counters::{CounterUnit, NativeCounterSample},
    };

    /// What keeps old row versions, with a transaction whose database is known and one whose database isn't.
    fn horizon(known: bool, unknown: bool) -> CleanupRow {
        let transaction = MssqlCleanupTransaction {
            session: NativeActivityIdentity { id: "42".into(), generation: "2026-01-01T00:00:00Z".into() },
            transaction: NativeActivityIdentity { id: "100".into(), generation: "2026-01-01T00:00:01".into() },
            observed_time_without_offset: "2026-01-01T00:10:00".into(),
            age_seconds: None,
            program: None,
            native_status: None,
            log_record_count: None,
            log_bytes_used: None,
            begin_lsn: None,
            row_version_participant: true,
            snapshot_isolation: None,
            transaction_sequence_number: None,
            versioning_age_seconds: None,
        };
        let one = |is_there: bool| is_there.then(|| Box::new(transaction.clone()));
        CleanupRow::Horizon(MssqlCleanupHorizon {
            oldest_confirmed: one(known),
            oldest_unattributed_versioning: one(unknown),
        })
    }

    /// Otherwise a reader takes the oldest transaction that is shown for the oldest one of the database.
    #[test]
    fn a_reader_learns_that_an_older_transaction_can_be_missing() {
        let unknown = Some(SourcePart::Because(WhyPartial::UnknownDatabase));
        for (known, other) in [(true, false), (true, true), (false, false), (false, true)] {
            assert_eq!(horizon(known, other).part(), other.then_some(unknown.clone()).flatten(), "{known} {other}");
        }

        // Only this row depends on whose transactions the login may see. The size of the version store doesn't.
        let size = CleanupRow::Tempdb(NativeCounterSample::gauge(
            "version_store",
            1,
            CounterUnit::Bytes,
            culprit_model::MeasurementScope::Server,
            "sys.dm_db_file_space_usage",
            "version_store_reserved_page_count",
        ));
        let sees_all = |row: &CleanupRow| [true, false].map(|database_wide| row.is_of_everybody(database_wide));
        assert_eq!((sees_all(&horizon(true, false)), sees_all(&size)), ([true, false], [true, true]));
    }
}
