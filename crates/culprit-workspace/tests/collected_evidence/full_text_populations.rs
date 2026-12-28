use super::fixture::Fixture;
use crate::capture_fixtures::assert_operational_capture;
use crate::capture_fixtures::full_text_populations::FullTextPopulationCase;
use crate::capture_fixtures::full_text_populations::full_text_population_evidence;
use crate::capture_fixtures::own_reports;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::CaptureIdentity;
use culprit_protocol::SourcePartition;

#[tokio::test]
async fn selected_runtime_populations_replay_the_same_original_rows_and_gaps_without_recovery_or_current_metadata() {
    for case in FullTextPopulationCase::ALL {
        let (source, records) = full_text_population_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let before = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert_operational_capture(&capture, &source, &records);
        let analysis = own_reports::full_text_populations::replayed(&capture);
        let report = own_reports::full_text_populations::only(&analysis.report);
        let expected = own_reports::full_text_populations::explained(&source, &records);
        assert_eq!(serde_json::to_value(report).unwrap(), serde_json::to_value(expected).unwrap());
        assert_eq!(analysis.context.source, source);
        assert_eq!(report.observed_rows, records.len() as u32);
        assert_eq!(fixture.recovery_object_reads(), before);
        assert_eq!(capture.metrics().recovery_objects, 0);
    }
}
#[test]
fn target_generation_role_scope_or_original_point_changes_cannot_borrow_an_authenticated_row() {
    let (source, records) = full_text_population_evidence(FullTextPopulationCase::Processing);
    for changed in ["catalog", "table", "created", "clock", "role", "scope"] {
        let mut altered = source.clone();
        if changed == "scope" {
            altered.partition = SourcePartition::Target;
        } else {
            let SourceObservation::Snapshot {
                snapshot,
                header: None,
                scope:
                    Some(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::MssqlFact::FullTextPopulationsScope {
                            target, database_writable, ..
                        },
                    )),
            } = &mut altered.observation
            else {
                panic!()
            };
            match changed {
                "catalog" => target.catalog_id += 1,
                "table" => target.table.object_id += 1,
                "created" => target.table.created_without_offset = "2019-01-02T00:00:00.000".into(),
                "clock" => snapshot.observed_until = snapshot.observed_from.clone(),
                "role" => *database_writable = false,
                _ => unreachable!(),
            }
        }
        assert!(
            records.iter().all(|row| ExportedRecord::new(
                &altered,
                &CaptureIdentity { observation_id: "original".into(), revision: None },
                row.clone()
            )
            .is_err()),
            "{changed}"
        );
    }
}
