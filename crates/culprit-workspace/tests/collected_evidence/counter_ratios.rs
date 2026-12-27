use super::fixture::Fixture;
use culprit_protocol::TelemetryStream;

use crate::capture_fixtures::counter_ratios::CounterRatioCase;
use crate::capture_fixtures::own_reports;
use culprit_core::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_model::coverage::SourceOutcome;

#[tokio::test]
async fn captured_counter_ratios_reuse_the_scan_view_and_preserve_original_exact_inputs_and_scope() {
    for case in CounterRatioCase::ALL {
        let (source, records) = crate::capture_fixtures::counter_ratios::counter_ratio_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(capture.is_read_complete());
        let analysis = own_reports::counter_ratios::replayed(&capture);
        let ratios = own_reports::counter_ratios::only(&analysis.report);
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.context.records.len(), records.len());
        let samples = records
            .iter()
            .map(|record| {
                let TelemetryRecord::Operational(culprit_core::Observation {
                    body: culprit_core::ObservationBody::CounterSet(set),
                    ..
                }) = record
                else {
                    panic!()
                };
                set.as_ref().clone()
            })
            .collect::<Vec<_>>();
        let native = source.observation.snapshot().unwrap();
        let coverage = &native.sources[0];
        let outcome = SourceOutcome {
            source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
            state: coverage.state,
            reason: None,
        };
        // The SDK may add its source failure reason; the typed rows and all explanation values share one pure view.
        let expected = culprit_mssql::resources::performance::ratios::explain(&samples, Some(&outcome), true).unwrap();
        assert_eq!(serde_json::to_value(&ratios.entries).unwrap(), serde_json::to_value(expected.entries).unwrap());
        for (actual, original) in capture.records().iter().zip(&records) {
            assert_eq!(actual.row(), &ExportedRecord::new(&source, capture.capture(), original.clone()).unwrap());
        }
        if case == CounterRatioCase::Exact {
            let mut scan: Snapshot =
                serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
            scan.pressure.get_or_insert_with(Default::default).native.resource_counters = Some(samples);
            scan.sources.retain(|source| source.source != outcome.source);
            scan.sources.push(outcome);
            let report = {
                let snapshot = scan;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            };
            // The report of the counters shows them, and nobody says them a second time.
            assert!(own_reports::counter_ratios::section(&report.sections).is_none());
            let counters = own_reports::performance_counters::section(&report.sections).unwrap();
            let report = counters.iter().find_map(|counters| counters.ratios.as_ref()).unwrap();
            assert_eq!(serde_json::to_value(&report.entries).unwrap(), serde_json::to_value(&ratios.entries).unwrap());
            assert!(serde_json::to_string(report).unwrap().contains("9007199254740993"));
        }
        assert_eq!(fixture.recovery_object_reads(), opened);
    }
}

#[tokio::test]
async fn a_missing_original_body_remains_partial_even_with_recovery_available() {
    let (source, records) = crate::capture_fixtures::counter_ratios::counter_ratio_evidence(CounterRatioCase::Exact);
    let fixture = Fixture::new(source.clone(), records).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(!capture.is_read_complete());
    assert!(capture.gaps().iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    let analysis = own_reports::counter_ratios::replayed(&capture);
    let ratios = own_reports::counter_ratios::only(&analysis.report);
    assert_eq!(analysis.context.source, source);
    assert!(!ratios.read_complete);
    assert_eq!(ratios.source_state, Some(culprit_model::coverage::SourceState::Partial));
    assert!(ratios.entries.is_empty());
    assert_eq!(capture.captured_rows(TelemetryStream::OperationalSamples), Some(1));
}
