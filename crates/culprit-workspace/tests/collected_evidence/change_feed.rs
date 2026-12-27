use super::*;
use crate::capture_fixtures::assert_operational_capture;
use crate::capture_fixtures::change_feed::ChangeFeedCase;
use crate::capture_fixtures::change_feed::change_feed_evidence;
use crate::capture_fixtures::own_reports;
use culprit_core::telemetry::NativeDataset;
use culprit_model::CaptureIdentity;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{CollectionTarget, SourcePartition, TelemetryStream};
#[tokio::test]
async fn original_change_feed_progress_errors_gaps_and_native_unknowns_replay_without_recovery_or_source_calls() {
    for case in ChangeFeedCase::ALL {
        let (source, rows) = change_feed_evidence(case);
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture =
            fixture.read_families(&[culprit_evidence::analytical::evidence::EvidenceFamily::OperationalSamples]).await;
        assert_operational_capture(&capture, &source, &rows);
        let a = own_reports::change_feed::replayed(&capture);
        let report = own_reports::change_feed::only(&a.report);
        assert_eq!(a.context.source, source);
        assert_eq!(report.context.as_ref().unwrap().target, source.target);
        assert_eq!(report.context.as_ref().unwrap().partition, source.partition);
        assert_eq!(a.context.records.len(), rows.len());
        assert_eq!(report.sources, source.observation.snapshot().unwrap().sources);
        if case == ChangeFeedCase::Empty {
            assert!(report.entries.is_empty());
            assert!(report.limitations.contains(&culprit_model::t!("view.change_feed.limit.delivery")));
        }
        if case == ChangeFeedCase::UnknownTask {
            assert!(
                report
                    .entries
                    .iter()
                    .filter(|e| e.kind == culprit_model::sections::change_capture::ChangeCaptureEntryKind::Error)
                    .all(|e| e.fields.iter().any(|f| f.key == "source_task" && f.value.as_deref() == Some("255")))
            );
        }
        assert!(a.context.source.target.database().unwrap().incarnation.is_none());
        assert_eq!(fixture.recovery_object_reads(), opened);
    }
}
#[tokio::test]
async fn missing_change_feed_body_retains_original_native_population_and_withdraws_complete_read_claims() {
    let (source, rows) = change_feed_evidence(ChangeFeedCase::ProgressAndError);
    let fixture = Fixture::new(source.clone(), rows).await;
    fixture.remove_row(TelemetryStream::OperationalSamples, 4);
    let capture =
        fixture.read_families(&[culprit_evidence::analytical::evidence::EvidenceFamily::OperationalSamples]).await;
    assert!(!capture.is_read_complete());
    let a = own_reports::change_feed::replayed(&capture);
    let report = own_reports::change_feed::only(&a.report);
    assert_eq!(report.source_state, culprit_model::coverage::SourceState::Partial);
    assert_eq!(report.sources[2].records, 2);
    assert!(!report.read_complete);
}
#[tokio::test]
async fn change_feed_cannot_borrow_cdc_dataset_coherent_foreign_engine_or_changed_source_bounds() {
    for change in ["family", "vendor", "bounds"] {
        let (mut source, rows) = change_feed_evidence(ChangeFeedCase::ProgressAndError);
        match change {
            "family" => {
                let SourceObservation::Snapshot { snapshot: h, header: None, scope: None } = &mut source.observation
                else {
                    unreachable!()
                };
                h.dataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::Cdc));
            }
            "vendor" => {
                let CollectionTarget::Database(db) = &mut source.target else { unreachable!() };
                db.engine = culprit_portable_roster::engine_ids::POSTGRES;
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    unreachable!()
                };
                member.engine = culprit_portable_roster::engine_ids::POSTGRES;
            }
            _ => {
                let SourceObservation::Snapshot { snapshot: h, header: None, scope: None } = &mut source.observation
                else {
                    unreachable!()
                };
                h.observed_until = "2020-01-01T00:00:02Z".into();
            }
        }
        assert!(
            rows.into_iter().any(|row| ExportedRecord::new(
                &source,
                &CaptureIdentity { observation_id: "original".into(), revision: None },
                row
            )
            .is_err()),
            "{change}"
        );
    }
}
