//! What a live read binds is what a saved capture accepts, row for row.
use super::*;
use culprit_core::{Observation, ObservationBody, facts::EngineFact};
use culprit_model::{CaptureIdentity, SourceContinuity, StateSourceCoverage};
use culprit_mssql::{
    backup_history::{MssqlBackupHistoryObservation, SOURCE as MSSQL_BACKUP_HISTORY_SOURCE},
    test_support::backup_history::point,
};

fn source(point: &MssqlBackupHistoryObservation) -> CollectionDescription {
    CollectionDescription {
        target: point.context.target.clone(),
        partition: point.context.partition.clone(),
        source: MSSQL_BACKUP_HISTORY_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::BackupHistory)),
                observed_from: point.context.observed_from.clone(),
                observed_until: point.context.observed_until.clone(),
                records: 1,
                sources: vec![StateSourceCoverage::observed(MSSQL_BACKUP_HISTORY_SOURCE.into(), 1, false)],
            },
            EngineFact::Mssql(MssqlFact::BackupHistoryScope {
                scope: Box::new(point.scope.clone()),
                database_writable: point.context.database_writable.unwrap(),
            }),
        ),
    }
}
fn row(point: MssqlBackupHistoryObservation) -> TelemetryRecord {
    TelemetryRecord::Operational(Observation::sample(
        MSSQL_BACKUP_HISTORY_SOURCE,
        point.key().unwrap(),
        ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlBackupHistory(Box::new(point)))),
    ))
}
fn exported(source: &CollectionDescription, point: MssqlBackupHistoryObservation) -> Result<ExportedRecord> {
    let roster = culprit_portable_roster::builtin_roster();
    ExportedRecord::new_in(
        source,
        &CaptureIdentity { observation_id: "original-backups".into(), revision: None },
        row(point),
        roster.require(&source.target.engine())?,
    )
}
#[test]
fn the_live_backup_binding_and_replay_require_the_same_original_row_membership() {
    let point = point();
    let frame = || BackupHistoryFrame {
        context: point.context.clone(),
        scope: point.scope.clone(),
        coverage: StateSourceCoverage::observed(MSSQL_BACKUP_HISTORY_SOURCE.into(), 1, false),
        records: vec![point.clone()],
    };
    let bound = bind_backup_history(frame()).unwrap();
    assert_eq!(bound.description, source(&point));
    assert_eq!(bound.records, vec![row(point.clone())]);

    let mut missing = frame();
    missing.records.clear();
    assert!(bind_backup_history(missing).is_err());
    let mut relabelled = frame();
    relabelled.coverage.source = culprit_core::source_id::SESSIONS.into();
    assert!(bind_backup_history(relabelled).is_err());

    let mut changed_role = frame();
    changed_role.records[0].context.database_writable = Some(!point.context.database_writable.unwrap());
    assert!(exported(&source(&point), changed_role.records[0].clone()).is_err());
    assert!(bind_backup_history(changed_role).is_err());
}
