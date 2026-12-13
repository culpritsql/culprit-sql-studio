//! Attach native backup history to its registered SQL Server snapshot and validate the resulting header.

use crate::telemetry::NativeDataset;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::MssqlDataset;

use super::MssqlFact;
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::backup_history::BackupHistoryFrame;

pub fn bind_backup_history(frame: BackupHistoryFrame) -> Result<FrozenObservation> {
    let BackupHistoryFrame { context, scope, coverage, records } = frame;
    let database_writable = context.database_writable.ok_or_else(|| CollectionStop::InvalidPage.error())?;
    super::selected_snapshot::selected_observation(
        context,
        coverage,
        MssqlFact::BackupHistoryScope { scope: Box::new(scope), database_writable },
        records.into_iter().map(|point| MssqlFact::MssqlBackupHistory(Box::new(point))),
    )
}

pub fn bind_backup_history_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = BackupHistoryFrame, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<BackupHistoryFrame, SourceReadMetrics>>> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection
        != CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::BackupHistory,
        )))
    {
        return Err(culprit_mssql::row::invalid_data());
    }
    FrozenSource::new(BoundFrozenReader::new(reader, |frame, _| bind_backup_history(frame)), request)
}
