use super::*;
use culprit_model::CaptureIdentity;
use culprit_protocol::{CollectionTarget, SourcePartition};
use culprit_workspace::capture_fixtures::assert_operational_capture;
use culprit_workspace::capture_fixtures::cdc::CdcCase;
use culprit_workspace::capture_fixtures::cdc::cdc_evidence;
use culprit_workspace::collected_resources;
#[tokio::test]
async fn cdc_originals_keep_all_native_outcomes_and_one_canonical_explanation_without_recovery() {
    for case in CdcCase::ALL {
        let (source, rows) = cdc_evidence(case);
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture =
            fixture.read_families(&[culprit_evidence::analytical::evidence::EvidenceFamily::OperationalSamples]).await;
        assert_operational_capture(&capture, &source, &rows);
        let analysis = collected_resources::cdc(&capture).unwrap();
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.report.context.as_ref().unwrap().target, source.target);
        assert_eq!(analysis.report.context.as_ref().unwrap().partition, source.partition);
        assert_eq!(analysis.context.records.len(), rows.len());
        let observations = rows
            .iter()
            .map(|row| match row {
                TelemetryRecord::Operational(row) => row,
                _ => unreachable!(),
            })
            .collect::<Vec<_>>();
        let canonical = culprit_core::telemetry::cdc_from_original(&source, &observations, true).unwrap();
        assert_eq!(*analysis.report, canonical);
        assert_eq!(fixture.recovery_object_reads(), opened);
        assert_eq!(analysis.context.source.target.database().unwrap().incarnation, None);
        if case == CdcCase::Disabled {
            assert_eq!(analysis.report.enabled, Some(false));
            assert!(analysis.report.entries.is_empty());
        }
        if case == CdcCase::UnknownFlag {
            assert_eq!(analysis.report.enabled, None);
        }
        for row in &analysis.context.records {
            if let TelemetryRecord::Operational(row) = &row.row.record
                && let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlCdc(point),
                )) = &row.body
            {
                assert_eq!(point.reset, culprit_model::time::ResetMarker::Unknown);
                assert!(culprit_core::telemetry::cdc_point_fits_source(point, &source));
            }
        }
    }
}
#[tokio::test]
async fn cdc_sdk_refuses_coherent_foreign_vendor_wrong_dataset_and_altered_original_bounds() {
    for change in ["vendor", "dataset", "bounds"] {
        let (mut source, rows) = cdc_evidence(CdcCase::ErrorAndProgress);
        match change {
            "vendor" => {
                let CollectionTarget::Database(database) = &mut source.target else { unreachable!() };
                database.engine = culprit_portable_roster::engine_ids::POSTGRES;
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else {
                    unreachable!()
                };
                member.engine = culprit_portable_roster::engine_ids::POSTGRES;
            }
            "dataset" => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut source.observation
                else {
                    unreachable!()
                };
                header.dataset = SnapshotDataset::Operational;
            }
            _ => {
                let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } =
                    &mut source.observation
                else {
                    unreachable!()
                };
                header.observed_until = "2020-01-01T00:00:02Z".into();
            }
        }
        assert!(
            rows.iter().any(|row| ExportedRecord::new(
                &source,
                &CaptureIdentity { observation_id: "original".into(), revision: None },
                row.clone()
            )
            .is_err()),
            "{change}"
        );
    }
}
