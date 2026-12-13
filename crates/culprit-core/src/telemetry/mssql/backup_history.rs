//! Retained database-native backup metadata is not collector recovery, an event feed or a restore guarantee.
use super::{CollectionDescription, NativeReadContext, Result, SnapshotDataset};
use crate::telemetry::{SourceObservation, StateSnapshotDescription};
use culprit_model::{SourceContinuity, StateSourceCoverage};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::CollectionStop;

pub use culprit_mssql::backup_history::{
    MAX_ROWS as MAX_MSSQL_BACKUP_HISTORY_ROWS, MssqlAzureSqlBackup, MssqlBackupFlags, MssqlBackupHistoryObservation,
    MssqlBackupHistoryProfile, MssqlBackupHistoryScope, MssqlBackupLsns, MssqlBackupRecord, MssqlBackupSoftware,
    MssqlBackupType, MssqlMsdbBackup, SOURCE as MSSQL_BACKUP_HISTORY_SOURCE,
};

pub(crate) fn backup_history_point_fits_source(
    point: &MssqlBackupHistoryObservation,
    source: &CollectionDescription,
) -> bool {
    let Ok((context, scope, coverage)) = qualified_backup_original(source) else { return false };
    point.fits_original(&context, scope, coverage.records)
}

pub fn backup_history_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && snapshot.dataset == SnapshotDataset::Mssql(MssqlDataset::BackupHistory)
        && matches!(snapshot.sources.as_slice(), [source]
            if culprit_mssql::backup_history::valid_coverage(source, snapshot.records))
}
/// The same nonrecursive original-header guard serves raw source-fit and canonical consumers, including empty reads.
pub fn backup_history_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    qualified_backup_original(source).map(|(context, _, _)| context)
}

pub(crate) fn qualified_backup_original(
    source: &CollectionDescription,
) -> Result<(NativeReadContext, &MssqlBackupHistoryScope, &StateSourceCoverage)> {
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::BackupHistoryScope { scope, database_writable })),
    } = &source.observation
    else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    let context = NativeReadContext {
        target: source.target.clone(),
        partition: source.partition.clone(),
        observed_from: snapshot.observed_from.clone(),
        observed_until: snapshot.observed_until.clone(),
        database_writable: Some(*database_writable),
    };
    if source.source != MSSQL_BACKUP_HISTORY_SOURCE
        || source.continuity != SourceContinuity::Unverified
        || !backup_history_header_is_valid(snapshot)
        || !scope.matches_context(&context)
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let [coverage] = snapshot.sources.as_slice() else {
        return Err(culprit_model::locate_error!(invalid()));
    };
    if !scope.accepts_coverage(coverage, snapshot.records) {
        return Err(culprit_model::locate_error!(invalid()));
    }
    Ok((context, scope, coverage))
}
fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}
#[cfg(test)]
pub(crate) mod tests;
