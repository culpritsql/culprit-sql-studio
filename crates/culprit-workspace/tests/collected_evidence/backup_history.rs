use super::*;
use crate::capture_fixtures::backup_history::BackupHistoryCase;
use crate::capture_fixtures::backup_history::assert_backup_history_capture;
use crate::capture_fixtures::backup_history::backup_history_evidence;
use culprit_core::telemetry::NativeDataset;
use culprit_model::CaptureIdentity;
use culprit_model::coverage::SourceState;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::backup::MssqlBackupRecord;
use culprit_protocol::{CollectionTarget, SourcePartition};
#[tokio::test]
async fn original_backup_profiles_keep_native_fields_retention_gaps_and_one_canonical_interpretation_without_recovery()
{
    for case in BackupHistoryCase::ALL {
        let (source, rows) = backup_history_evidence(case);
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture =
            fixture.read_families(&[culprit_evidence::analytical::evidence::EvidenceFamily::OperationalSamples]).await;
        assert_backup_history_capture(&capture, &source, &rows);
        let analysis = culprit_workspace::collected_resources::backup_history(&capture).unwrap();
        let observations = rows
            .iter()
            .map(|row| match row {
                TelemetryRecord::Operational(row) => row,
                _ => unreachable!(),
            })
            .collect::<Vec<_>>();
        let canonical = culprit_core::analysis::backup_history::explain(
            culprit_core::analysis::backup_history::BackupHistoryEvidence {
                source: &source,
                observations: &observations,
                read_complete: true,
            },
        )
        .unwrap();
        assert_eq!(*analysis.report, canonical, "{case:?}");
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.context.records.len(), rows.len());
        assert_eq!(fixture.recovery_object_reads(), opened);
        assert!(!analysis.report.source.complete_scope);
        assert_eq!(
            analysis.report.source_state,
            if matches!(
                case,
                BackupHistoryCase::PermissionDenied
                    | BackupHistoryCase::Hyperscale
                    | BackupHistoryCase::UnknownDeployment
            ) {
                SourceState::Unavailable
            } else {
                SourceState::Partial
            }
        );
        assert_eq!(analysis.report.entries.len(), rows.len());
        if case == BackupHistoryCase::DamagedNative {
            assert_eq!(analysis.report.entries[0].explanation, culprit_model::t!("view.backup_history.entry.damaged"));
        }
        if case == BackupHistoryCase::NullableNative {
            let MssqlBackupRecord::Msdb(row) = &analysis.report.entries[0].native else { unreachable!() };
            assert_eq!((row.backup_type, row.time_zone_quarter_hours), (None, None));
            assert_eq!(row.initiator_user_name, None);
        }
    }
}
#[tokio::test]
async fn backups_refuse_coherent_foreign_vendor_or_altered_original_scope_before_export() {
    for change in ["vendor", "dataset", "scope", "member", "bounds"] {
        let (mut source, rows) = backup_history_evidence(BackupHistoryCase::MsdbNative);
        match change {
            "vendor" => {
                let CollectionTarget::Database(database) = &mut source.target else { unreachable!() };
                database.engine = culprit_portable_roster::engine_ids::POSTGRES;
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    unreachable!()
                };
                member.engine = culprit_portable_roster::engine_ids::POSTGRES;
            }
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    unreachable!()
                };
                member.native.id = "other-member".into();
            }
            _ => {
                let SourceObservation::Snapshot {
                    snapshot,
                    header: None,
                    scope:
                        Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::BackupHistoryScope {
                            scope,
                            ..
                        })),
                } = &mut source.observation
                else {
                    unreachable!()
                };
                match change {
                    "dataset" => snapshot.dataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::Cdc)),
                    "scope" => scope.database_id = 8,
                    _ => snapshot.observed_until = "2020-01-01T00:00:02Z".into(),
                }
            }
        }
        assert!(
            rows.iter().all(|row| ExportedRecord::new(
                &source,
                &CaptureIdentity { observation_id: "original".into(), revision: None },
                row.clone()
            )
            .is_err()),
            "{change}"
        );
    }
}
