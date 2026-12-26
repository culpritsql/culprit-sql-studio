//! Attach native backup history to its registered SQL Server snapshot and validate the resulting header.

use super::capture_binding::{CaptureBinding, require_snapshot};
use culprit_core::telemetry::NativeDataset;
use culprit_mssql::backup_history::reads::BackupHistoryRequest;
use culprit_mssql_portable::capture::MssqlDataset;

use super::MssqlFact;
use culprit_core::{read_adapter::FrozenObservation, telemetry::*};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::backup_history::BackupHistoryFrame;

fn bind_backup_history(frame: BackupHistoryFrame) -> Result<FrozenObservation> {
    let BackupHistoryFrame { context, scope, coverage, records } = frame;
    let database_writable = context.database_writable.ok_or_else(|| CollectionStop::InvalidPage.error())?;
    super::selected_snapshot::selected_observation(
        context,
        coverage,
        MssqlFact::BackupHistoryScope { scope: Box::new(scope), database_writable },
        records.into_iter().map(|point| MssqlFact::MssqlBackupHistory(Box::new(point))),
    )
}

impl CaptureBinding for BackupHistoryRequest {
    type Frame = BackupHistoryFrame;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        request.subject.require_database()?;
        require_snapshot(request, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::BackupHistory)))?;
        Ok(Self)
    }

    fn bind(frame: BackupHistoryFrame, _: &CollectionRequest) -> Result<FrozenObservation> {
        bind_backup_history(frame)
    }
}

#[cfg(test)]
mod tests;
