use super::fixture::Fixture;
use crate::capture_fixtures::assert_operational_capture;
use crate::capture_fixtures::columnstore_rowgroups::ColumnstoreRowgroupCase;
use crate::capture_fixtures::columnstore_rowgroups::columnstore_rowgroup_evidence;
use crate::capture_fixtures::own_reports;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::CaptureIdentity;
use culprit_protocol::SourcePartition;
#[tokio::test]
async fn selected_rowgroups_replay_original_owner_exact_quantities_and_one_canonical_explanation() {
    for case in ColumnstoreRowgroupCase::ALL {
        let (source, records) = columnstore_rowgroup_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let before = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert_operational_capture(&capture, &source, &records);
        let analysis = own_reports::columnstore_rowgroups::replayed(&capture);
        let report = own_reports::columnstore_rowgroups::only(&analysis.report);
        let expected = own_reports::columnstore_rowgroups::explained(&source, &records);
        assert_eq!(serde_json::to_value(report).unwrap(), serde_json::to_value(expected).unwrap());
        assert_eq!(analysis.context.source, source);
        assert_eq!(fixture.recovery_object_reads(), before);
        assert_eq!(capture.metrics().recovery_objects, 0);
    }
}
#[tokio::test]
async fn selected_rowgroup_analysis_refuses_foreign_target_and_source_clock_instead_of_borrowing_rows() {
    let (source, records) = columnstore_rowgroup_evidence(ColumnstoreRowgroupCase::States);
    for change in ["target", "clock", "scope"] {
        let mut altered = source.clone();
        if change == "scope" {
            altered.partition = SourcePartition::Target;
        } else {
            let SourceObservation::Snapshot {
                snapshot,
                header: None,
                scope:
                    Some(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::MssqlFact::ColumnstoreRowgroupsScope { target, .. },
                    )),
            } = &mut altered.observation
            else {
                panic!()
            };
            if change == "target" {
                target.index_id = 2;
            } else {
                snapshot.observed_until = snapshot.observed_from.clone();
            }
        }
        let capture = CaptureIdentity { observation_id: "original".into(), revision: None };
        assert!(records.iter().all(|row| ExportedRecord::new(&altered, &capture, row.clone()).is_err()), "{change}");
    }
}
