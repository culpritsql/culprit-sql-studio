//! Attach native backup history to its registered SQL Server snapshot and validate the resulting header.

use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

use super::MssqlFact;
use crate::{
    read_adapter::{FrozenBinding, FrozenObservation},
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

pub fn prepare_backup_history_capture(request: &CollectionRequest) -> Result<FrozenBinding<BackupHistoryFrame>> {
    request.validate()?;
    request.subject.require_database()?;
    if request.selection
        != CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(
            MssqlDataset::BackupHistory,
        )))
    {
        return Err(culprit_mssql::row::invalid_data());
    }
    Ok(FrozenBinding::new(request.clone(), |frame, _| bind_backup_history(frame)))
}
