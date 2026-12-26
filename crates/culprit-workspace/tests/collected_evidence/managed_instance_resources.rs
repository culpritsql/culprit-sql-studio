use culprit_protocol::{TelemetryStream, captured_snapshot::CapturedPopulation};
mod interpretation;
use super::fixture::Fixture;
use super::*;
use crate::capture_fixtures::managed_instance_resources::ManagedInstanceResourceCase;
use crate::capture_fixtures::managed_instance_resources::managed_instance_resource_case;
use culprit_evidence::analytical::evidence::EvidenceFamily;
#[tokio::test]
async fn original_mi_history_reuses_one_report_without_current_member_or_operational_pressure() {
    for case in ManagedInstanceResourceCase::ALL {
        let (source, rows) = managed_instance_resource_case(case);
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::ResourceSamples]).await;
        let analysis = culprit_workspace::collected_resources::managed_instance_resources(&capture).unwrap();
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.report.observed_rows, rows.len() as u32);
        assert_eq!(fixture.recovery_object_reads(), opened);
        let observations = rows
            .into_iter()
            .map(|row| match row {
                TelemetryRecord::ResourceSample(culprit_core::telemetry::ResourceSampleRecord::ManagedInstance(
                    row,
                )) => *row,
                _ => panic!(),
            })
            .collect::<Vec<_>>();
        let expected = source.validate_population(&observations, true).unwrap().explain();
        assert_eq!(analysis.report.as_ref(), &expected);
    }
}
#[tokio::test]
async fn missing_interval_body_preserves_original_native_population_without_recovery_or_healthy_zero() {
    let (source, rows) = managed_instance_resource_case(ManagedInstanceResourceCase::Complete);
    let fixture = Fixture::new(source.clone(), rows).await;
    fixture.remove_first_row(TelemetryStream::ResourceSamples);
    let capture = fixture.read_families(&[EvidenceFamily::ResourceSamples]).await;
    let report = culprit_workspace::collected_resources::managed_instance_resources(&capture).unwrap().report;
    assert_eq!(report.recorded_rows, Some(1));
    assert_eq!(report.observed_rows, 0);
    assert_eq!(report.source_state, culprit_model::coverage::SourceState::Partial);
    assert!(!report.read_complete);
    assert!(report.intervals.is_empty());
    assert_eq!(capture.source(), &source);
}

#[tokio::test]
async fn managed_instance_history_preserves_interval_order_and_the_surviving_original_ordinal() {
    use culprit_core::facts::{EngineFact, MssqlFact};
    use culprit_core::telemetry::ResourceSampleRecord;

    let (mut source, records) = managed_instance_resource_case(ManagedInstanceResourceCase::Complete);
    let SourceObservation::SampleHistory {
        scope: Some(EngineFact::Mssql(MssqlFact::MssqlManagedInstanceResourcesScope(mut history))),
        ..
    } = source.observation
    else {
        panic!()
    };
    history.coverage.records = 2;
    history.native_rows = 2;
    source.observation = SourceObservation::SampleHistory {
        header: history.header(),
        scope: Some(MssqlFact::MssqlManagedInstanceResourcesScope(history).into()),
    };
    let TelemetryRecord::ResourceSample(ResourceSampleRecord::ManagedInstance(first)) = &records[0] else { panic!() };
    let mut second = first.as_ref().clone();
    second.started_at.clone_from(&first.ended_at);
    second.ended_at = "2020-01-01T06:00:30.000000000Z".into();
    second.io_request = Some("17".into());

    let first = first.as_ref();
    let expected = source.validate_population([first, &second], true).unwrap().explain();
    assert!(source.validate_population([&second, first], true).is_err());
    assert!(source.validate_population([first, first], true).is_err());
    let fixture = Fixture::new(source, vec![first.clone().into(), second.into()]).await;
    let capture = fixture.read_families(&[EvidenceFamily::ResourceSamples]).await;
    let complete = culprit_workspace::collected_resources::managed_instance_resources(&capture).unwrap();
    assert_eq!(*complete.report, expected);

    fixture.remove_first_row(TelemetryStream::ResourceSamples);
    let sparse = fixture.read_families(&[EvidenceFamily::ResourceSamples]).await;
    let report = culprit_workspace::collected_resources::managed_instance_resources(&sparse).unwrap().report;
    assert!(!report.read_complete);
    assert_eq!(report.recorded_rows, Some(2));
    assert_eq!(report.intervals, expected.intervals[1..]);
}
