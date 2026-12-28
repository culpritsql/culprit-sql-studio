use culprit_protocol::TelemetryStream;
mod interpretation;
use super::fixture::Fixture;
use super::*;
use crate::capture_fixtures::managed_instance_resources::ManagedInstanceResourceCase;
use crate::capture_fixtures::managed_instance_resources::{explained, managed_instance_resource_case, own_interval};
use crate::capture_fixtures::own_reports::managed_instance_resources::{only, replayed};
use culprit_evidence::analytical::evidence::EvidenceFamily;
#[tokio::test]
async fn original_mi_history_reuses_one_report_without_current_member_or_operational_pressure() {
    for case in ManagedInstanceResourceCase::ALL {
        let (source, rows) = managed_instance_resource_case(case);
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::ResourceSamples]).await;
        let analysis = replayed(&capture);
        assert_eq!(analysis.context.source, source);
        assert_eq!(only(&analysis.report).observed_rows, rows.len() as u32);
        assert_eq!(fixture.recovery_object_reads(), opened);
        let expected = explained(&source, rows.iter().map(own_interval), true).unwrap();
        assert_eq!(only(&analysis.report), &expected);
    }
}
#[tokio::test]
async fn missing_interval_body_preserves_original_native_population_without_recovery_or_healthy_zero() {
    let (source, rows) = managed_instance_resource_case(ManagedInstanceResourceCase::Complete);
    let fixture = Fixture::new(source.clone(), rows).await;
    fixture.remove_first_row(TelemetryStream::ResourceSamples);
    let capture = fixture.read_families(&[EvidenceFamily::ResourceSamples]).await;
    let analysis = replayed(&capture);
    let report = only(&analysis.report);
    assert_eq!(report.recorded_rows, Some(1));
    assert_eq!(report.observed_rows, 0);
    assert_eq!(report.source_state, culprit_model::coverage::SourceState::Partial);
    assert!(!report.read_complete);
    assert!(report.intervals.is_empty());
    assert_eq!(capture.source(), &source);
}

#[tokio::test]
async fn managed_instance_history_preserves_interval_order_and_the_surviving_original_ordinal() {
    use crate::capture_fixtures::MssqlFact;
    use culprit_core::facts::EngineFact;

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
    let first = own_interval(&records[0]);
    let mut second = first.clone();
    second.started_at.clone_from(&first.ended_at);
    second.ended_at = "2020-01-01T06:00:30.000000000Z".into();
    second.io_request = Some("17".into());

    let expected = explained(&source, [first, &second], true).unwrap();
    assert!(explained(&source, [&second, first], true).is_err());
    assert!(explained(&source, [first, first], true).is_err());
    let fixture = Fixture::new(source, vec![first.clone().into(), second.into()]).await;
    let capture = fixture.read_families(&[EvidenceFamily::ResourceSamples]).await;
    assert_eq!(only(&replayed(&capture).report), &expected);

    fixture.remove_first_row(TelemetryStream::ResourceSamples);
    let sparse = fixture.read_families(&[EvidenceFamily::ResourceSamples]).await;
    let sparse = replayed(&sparse);
    let report = only(&sparse.report);
    assert!(!report.read_complete);
    assert_eq!(report.recorded_rows, Some(2));
    assert_eq!(report.intervals, expected.intervals[1..]);
}
