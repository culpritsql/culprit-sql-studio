use super::fixture::Fixture;
use crate::capture_fixtures::maintenance_progress::maintenance_progress_evidence_cases;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceGapReason;
use culprit_model::coverage::SourceState;
use culprit_model::identity::FocusedRequestMembership;
use culprit_protocol::TelemetryStream;
use culprit_workspace::collected_resources;
mod non_index;

#[tokio::test]
async fn native_maintenance_points_reuse_the_pure_report_and_keep_original_context_once_without_payload_reads() {
    let cases = maintenance_progress_evidence_cases();
    assert_eq!(cases.len(), 16);
    for (source, records) in cases {
        let (snapshot, result) = source.observation.maintenance_progress_result().unwrap();
        let raw = MaintenanceProgressSnapshot {
            source: snapshot.sources[0].source.clone(),
            context: result.read_context(&source, snapshot),
            coverage: snapshot.sources[0].clone(),
            result: result.clone(),
            observations: records
                .iter()
                .map(|row| {
                    let TelemetryRecord::Operational(obs) = row else { panic!() };
                    obs.clone()
                })
                .collect(),
        };
        let expected = culprit_core::analysis::maintenance_progress::explain(&raw, true).unwrap();
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let before = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(capture.is_read_complete(), "{:?}", capture.gaps());
        let analysis = collected_resources::maintenance_progress(&capture).unwrap();
        assert_eq!(serde_json::to_value(&analysis.report).unwrap(), serde_json::to_value(expected).unwrap());
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.context.records.len(), records.len());
        assert_eq!(fixture.recovery_object_reads(), before);
        assert_eq!(analysis.context.metrics.recovery_objects, 0);
        assert!(
            analysis.context.records.iter().zip(&records).all(|(retained, original)| retained.row.record == *original)
        );
        let report = serde_json::to_value(&analysis.report).unwrap();
        for absent in ["snapshot", "workload", "sql", "completed_at", "resource_bytes", "percent"] {
            assert!(report.get(absent).is_none(), "{absent}");
        }
    }
}

#[tokio::test]
async fn missing_native_row_preserves_original_membership_and_count_without_fabricating_completion() {
    let (source, rows) = maintenance_progress_evidence_cases().into_iter().find(|(_, rows)| !rows.is_empty()).unwrap();
    let fixture = Fixture::new(source.clone(), rows).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(!capture.is_read_complete());
    let analysis = collected_resources::maintenance_progress(&capture).unwrap();
    assert!(analysis.report.entries.is_empty());
    assert_eq!(analysis.report.membership, FocusedRequestMembership::Observed);
    assert_eq!(analysis.report.native_rows, 1);
    assert_eq!(analysis.report.observed_rows, 0);
    assert_eq!(analysis.report.source_state, SourceState::Partial);
    let (_, operational) = culprit_core::retained_synthesis::collected_resources::explain_operational_in(
        &capture,
        culprit_core::LocalCaptureAnalysisKind::MaintenanceProgress,
        &culprit_portable_roster::builtin_roster(),
        &Default::default(),
    )
    .unwrap();
    let culprit_core::LocalSnapshotReport::MaintenanceProgress(operational) = operational else { panic!() };
    let reason = analysis.report.source_reason.as_ref().unwrap();
    assert_eq!(reason.source(), Some(&culprit_model::message!("engine.collected_resources.incomplete_read")));
    assert_eq!(serde_json::to_value(&*operational).unwrap(), serde_json::to_value(&analysis.report).unwrap());
    assert_eq!(analysis.context.source, source);
    assert!(analysis.context.read_gaps.iter().any(|gap| gap.reason == EvidenceGapReason::MissingRows));
}

#[tokio::test]
async fn ysql_estimate_below_done_and_pg_exact_counts_remain_distinct_without_rounded_metrics() {
    let mut saw_pg = false;
    let mut saw_ysql = false;
    for (source, records) in maintenance_progress_evidence_cases().into_iter().filter(|(_, rows)| !rows.is_empty()) {
        let fixture = Fixture::new(source, records).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let report = collected_resources::maintenance_progress(&capture).unwrap().report;
        let entry = &report.entries[0];
        for metric in &entry.metrics {
            if metric.is("view.maintenance_progress.metric.blocks_total") {
                saw_pg = true;
                assert_eq!(metric.text.as_deref(), Some("9007199254740993"));
            }
            if metric.is("view.maintenance_progress.metric.ysql_done") {
                saw_ysql = true;
                assert_eq!(metric.text.as_deref(), Some("9007199254740993"));
            }
        }
    }
    assert!(saw_pg && saw_ysql);
}
