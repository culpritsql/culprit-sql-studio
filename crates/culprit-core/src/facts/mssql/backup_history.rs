//! Attach native backup history to its registered SQL Server snapshot and validate the resulting header.
use super::{EngineFact, MssqlFact};
use crate::{Observation, Result, read_adapter::FrozenObservation, telemetry::*};
use culprit_mssql::backup_history::{BackupHistoryFrame, SOURCE};

pub fn bind_backup_history(frame: BackupHistoryFrame) -> Result<FrozenObservation> {
    let BackupHistoryFrame { context, scope, coverage, records } = frame;
    let database_writable = context.database_writable.ok_or_else(|| CollectionStop::InvalidPage.error())?;
    let records = records
        .into_iter()
        .map(|point| {
            Ok(TelemetryRecord::Operational(Observation::engine_sample(
                SOURCE,
                point.key()?,
                EngineFact::Mssql(MssqlFact::MssqlBackupHistory(Box::new(point))),
            )))
        })
        .collect::<Result<Vec<_>>>()?;
    let description = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Mssql(MssqlDataset::BackupHistory),
                observed_from: context.observed_from,
                observed_until: context.observed_until,
                records: records.len() as u32,
                sources: vec![coverage],
            },
            MssqlFact::BackupHistoryScope { scope: Box::new(scope), database_writable },
        ),
    };
    backup_history_context(&description)?;
    Ok(FrozenObservation { description, records })
}
