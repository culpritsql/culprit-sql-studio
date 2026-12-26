use super::fixture::Fixture;
use crate::common::runtime_distributions::runtime_distribution_evidence_cases;
use culprit_core::{
    EngineReport, EngineReportKind, collected_resource_analysis::CollectedResourceAnalysis, evidence::EvidenceCapture,
    telemetry::*,
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_model::{
    MeasurementScope,
    coverage::{SourceOutcome, SourceState},
    error::ErrorDetail,
    time::ResetMarker,
};
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::DeliveryProblem,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
};
use culprit_mysql_knowledge::{
    own_reports::{MysqlReport, MysqlReportKind},
    runtime_distribution_report::{self, RecordedDistribution},
};
use culprit_mysql_portable::reports::RuntimeDistributionReport;
use culprit_protocol::{CollectionTarget, ObservedSample, TelemetryStream};
use culprit_workspace::collected_resources;

fn runtime_distributions(
    capture: &EvidenceCapture,
) -> culprit_model::Result<CollectedResourceAnalysis<RuntimeDistributionReport>> {
    let kind = EngineReportKind::Mysql(MysqlReportKind::RuntimeDistributions);
    let read = collected_resources::engine_report_in(capture, &culprit_portable_roster::builtin_roster(), kind)?;
    let EngineReport::Mysql(MysqlReport::RuntimeDistributions(report)) = read.report else { panic!("another report") };
    Ok(CollectedResourceAnalysis { context: read.context, report: *report })
}

#[tokio::test]
async fn authenticated_distributions_reuse_the_pure_view_with_exact_native_populations_retained_once() {
    for (source, rows) in runtime_distribution_evidence_cases() {
        let outcomes = source
            .observation
            .snapshot()
            .unwrap()
            .sources
            .iter()
            .map(|coverage| SourceOutcome {
                source: culprit_model::SourceId::parse(&coverage.source).expect("a valid source identifier"),
                state: coverage.state,
                reason: None,
            })
            .collect::<Vec<_>>();
        let observations = rows
            .iter()
            .map(|row| {
                let TelemetryRecord::Operational(row) = row else { panic!() };
                let culprit_core::ObservationBody::RuntimeDistribution(point) = &row.body else { panic!() };
                RecordedDistribution { sample: ObservedSample::plain(&row.source, &row.key, row.scope), point }
            })
            .collect::<Vec<_>>();
        let expected = runtime_distribution_report::explain(&observations, &outcomes).unwrap();
        let fixture = Fixture::new(source.clone(), rows.clone()).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(capture.is_read_complete(), "{:?}", capture.gaps());
        let result = runtime_distributions(&capture).unwrap();
        assert_eq!(serde_json::to_value(&result.report).unwrap(), serde_json::to_value(expected).unwrap());
        assert_eq!(result.context.source, source);
        assert_eq!(result.context.records.len(), rows.len());
        for row in rows {
            let expected = ExportedRecord::new(&source, capture.capture(), row).unwrap();
            assert_eq!(result.context.records.iter().filter(|record| record.row == expected).count(), 1);
        }
        let output = serde_json::to_value(result).unwrap();
        assert!(
            output.get("snapshot").is_none() && output.get("workload").is_none() && output.get("findings").is_none()
        );
        assert!(output["report"].get("histogram").is_none());
    }
}

#[tokio::test]
async fn native_summary_and_later_histogram_keep_different_counts_clocks_and_unknown_epochs() {
    let (source, rows) = runtime_distribution_evidence_cases().remove(0);
    let fixture = Fixture::new(source, rows).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result = runtime_distributions(&capture).unwrap();
    assert_eq!(result.report.entries.len(), 2);
    let mut clocks = std::collections::BTreeSet::new();
    for entry in &result.report.entries {
        assert_eq!(entry.reset, ResetMarker::Unknown);
        clocks.insert(entry.observed_at.clone());
    }
    assert_eq!(clocks.len(), 2);
    let native = result
        .context
        .records
        .iter()
        .map(|record| {
            let TelemetryRecord::Operational(culprit_core::Observation {
                body: culprit_core::ObservationBody::RuntimeDistribution(point),
                ..
            }) = &record.row.record
            else {
                panic!()
            };
            point.as_ref()
        })
        .collect::<Vec<_>>();
    let summary = native.iter().find(|point| point.distribution.source == "native-summary").unwrap();
    let histogram = native.iter().find(|point| point.distribution.source == "native-histogram").unwrap();
    assert_eq!(summary.distribution.population.sample_count(), None);
    assert_eq!(histogram.distribution.population.sample_count(), Some(1000));
    assert_eq!(
        histogram.distribution.histogram[1].upper,
        culprit_model::workload::RuntimeDuration::Picoseconds { value: culprit_model::Counter::new(u64::MAX) }
    );
    assert_eq!(
        summary.identity, histogram.identity,
        "a shared identity never combines independently observed populations"
    );
}

#[tokio::test]
async fn source_unavailability_and_exact_empty_capture_remain_distinct_without_healthy_absence() {
    for (source, rows) in runtime_distribution_evidence_cases().into_iter().skip(2) {
        let expected = source.observation.snapshot().unwrap().sources[0].state;
        let fixture = Fixture::new(source, rows).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let result = runtime_distributions(&capture).unwrap();
        assert!(result.report.entries.is_empty());
        assert_eq!(result.report.sources[0].state, expected);
        assert!(result.report.summary.contains("does not establish"));
        assert!(result.context.read_gaps.is_empty());
    }
}

#[tokio::test]
async fn missing_rows_and_missing_publication_stay_store_gaps_without_rewriting_native_source_coverage() {
    let (source, rows) = runtime_distribution_evidence_cases().remove(0);
    let fixture = Fixture::new(source, rows).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result = runtime_distributions(&capture).unwrap();
    assert_eq!(result.report.entries.len(), 1);
    assert!(result.context.read_gaps.iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
    assert!(result.report.sources.iter().all(|source| source.state == SourceState::Partial));
    fixture.unpublish();
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let result = runtime_distributions(&capture).unwrap();
    assert!(result.report.entries.is_empty());
    assert_eq!(result.context.read_gaps[0].reason, EvidenceGapReason::NotPublished);
}

#[tokio::test]
async fn warehouse_gaps_preserve_each_native_sources_unavailability_or_inapplicability() {
    for expected in [SourceState::Unavailable, SourceState::NotApplicable] {
        let (mut source, rows) = runtime_distribution_evidence_cases().remove(1);
        let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } = &mut source.observation
        else {
            panic!()
        };
        native.sources[1] = match expected {
            SourceState::Unavailable => StateSourceCoverage::unavailable(
                "native-histogram".into(),
                culprit_model::error::ErrorCode::PermissionDenied,
                None,
            ),
            SourceState::NotApplicable => StateSourceCoverage::not_applicable("native-histogram".into()),
            _ => unreachable!(),
        };
        let fixture = Fixture::new(source.clone(), rows).await;
        fixture.remove_first_row(TelemetryStream::OperationalSamples);
        for unpublished in [false, true] {
            if unpublished {
                fixture.unpublish();
            }
            let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
            assert!(!capture.is_read_complete());
            let result = runtime_distributions(&capture).unwrap();
            assert!(result.report.entries.is_empty());
            assert_eq!(
                result.report.sources.iter().find(|source| source.source == "native-histogram").unwrap().state,
                expected
            );
            assert_eq!(
                result.report.sources.iter().find(|source| source.source == "retained-native-runs").unwrap().state,
                SourceState::Partial
            );
            let expected_gap =
                if unpublished { EvidenceGapReason::NotPublished } else { EvidenceGapReason::MissingRows };
            assert!(result.context.read_gaps.iter().any(|gap| gap.reason == expected_gap));
            assert_eq!(result.context.source, source, "native qualification remains independently authenticated");
        }
    }
}

#[test]
fn a_distribution_and_an_ordinary_gauge_cannot_exchange_receipts() {
    use culprit_model::{
        CaptureIdentity,
        native_counters::{CounterUnit, NativeCounterSample},
    };

    let (source, rows) = runtime_distribution_evidence_cases().remove(0);
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&source.target.engine()).unwrap();
    let capture = CaptureIdentity { observation_id: "native-runtime".into(), revision: None };
    let point = &rows[0];
    let row = point.operational().unwrap();
    let gauge = NativeCounterSample::gauge(
        "count",
        1,
        CounterUnit::Count,
        MeasurementScope::Database,
        "native-object",
        "native-column",
    );
    let unrelated = TelemetryRecord::Operational(culprit_core::Observation::sample(
        row.source.clone(),
        gauge.key.clone(),
        culprit_core::ObservationBody::CounterSample(gauge),
    ));
    let mut conflicting = point.clone();
    let TelemetryRecord::Operational(duplicate) = &mut conflicting else { panic!() };
    duplicate.identity = Some(NativeIdentity::new("other-acquisition"));
    let mut mislabelled = point.clone();
    let TelemetryRecord::Operational(other) = &mut mislabelled else { panic!() };
    other.scope = MeasurementScope::Server;
    let mut ordinary = source.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut ordinary.observation else { panic!() };
    snapshot.dataset = SnapshotDataset::Operational;
    for (description, body, supported) in [
        (&source, point, true),
        (&ordinary, &unrelated, true),
        (&source, &unrelated, false),
        (&source, &conflicting, false),
        (&source, &mislabelled, false),
        (&ordinary, point, false),
    ] {
        let exported = ExportedRecord::new_in(description, &capture, body.clone(), engine);
        assert_eq!(exported.is_ok(), supported, "export {:?}", description.observation.snapshot_dataset());
        assert_eq!(
            body.validate_retained_native_row(description).is_ok(),
            supported,
            "replay {:?}",
            description.observation.snapshot_dataset()
        );
    }
}

#[tokio::test]
async fn wrong_dataset_family_subject_scope_or_capture_clock_is_rejected() {
    for shape in ["dataset", "family", "subject", "scope", "clock"] {
        let (mut source, mut rows) = runtime_distribution_evidence_cases().remove(0);
        match shape {
            "dataset" => {
                let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                native.dataset = SnapshotDataset::Operational;
            }
            "subject" => {
                source.target = CollectionTarget::Shared(SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::MYSQL,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("namespace"),
                    native: NativeIdentity::new("instance"),
                })
            }
            "scope" | "clock" => {
                let TelemetryRecord::Operational(row) = &mut rows[0] else { panic!() };
                let culprit_core::ObservationBody::RuntimeDistribution(point) = &mut row.body else { panic!() };
                if shape == "scope" {
                    point.scope = MeasurementScope::Server;
                    // Keep the native sample valid so the database read must reject its server scope.
                    row.scope = point.scope;
                } else {
                    point.observed_at = culprit_model::UtcInstant::parse("2020-01-01T12:00:02Z").unwrap();
                }
                row.key = point.key().unwrap();
            }
            "family" => {}
            _ => unreachable!(),
        }
        let capture = if shape == "family" {
            Fixture::new(source, rows).await.read_families(&[EvidenceFamily::ResourceSamples]).await
        } else {
            Fixture::read_after_refusal(
                source,
                rows,
                EvidenceFamily::OperationalSamples,
                culprit_evidence::analytical::test_support::retained::OriginalRefusal::UnscopedSample,
            )
            .await
        };
        let error = runtime_distributions(&capture).unwrap_err();
        let expected = if matches!(shape, "scope" | "clock") {
            DeliveryProblem::Integrity
        } else {
            DeliveryProblem::UnsupportedSchema
        };
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(expected)), "{shape}");
    }
}
