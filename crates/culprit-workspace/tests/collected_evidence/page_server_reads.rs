use super::fixture::Fixture;
use crate::capture_fixtures::own_reports;
use crate::capture_fixtures::page_server_reads::assert_page_server_read_capture;
use crate::capture_fixtures::page_server_reads::page_server_read_evidence_cases;
use culprit_core::retained_synthesis::collected_resources::ReportCompanions;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::coverage::SourceState;
use culprit_model::identity::NativeIdentity;
use culprit_mssql::query_store::page_server_reads::{PageServerProperty, report::CapturedPageServerReadReport};
use culprit_mssql_portable::reports::page_reads::{
    PageServerReadAvailability, PageServerReadEntryIdentity, PageServerReadStatistics,
};
use culprit_protocol::TelemetryStream;

fn page_server_reads(
    capture: &culprit_core::evidence::EvidenceCapture,
    definitions: Option<&culprit_core::evidence::EvidenceCapture>,
) -> culprit_model::Result<crate::capture_fixtures::own_reports::UnwrappedEngineReport<CapturedPageServerReadReport>> {
    own_reports::page_server_reads::unpacked_with(
        capture,
        ReportCompanions { query_definitions: definitions, ..Default::default() },
    )
}

#[tokio::test]
async fn original_runtime_fragments_reuse_the_pure_explanation_with_no_definition_or_recovery_read() {
    for case in page_server_read_evidence_cases() {
        let fixture = Fixture::new(case.source.clone(), case.records.clone()).await;
        let before = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::QueryRuntime]).await;
        assert_page_server_read_capture(&capture, &case.source, &case.records);
        let analysis = page_server_reads(&capture, None).unwrap();
        assert_eq!(analysis.context.source, case.source);
        let native_rows = case.records.iter().filter(|row| row.stream() == TelemetryStream::QueryRuntime).count();
        assert_eq!(analysis.context.records.len(), native_rows);
        assert_eq!(analysis.report.entries.len(), native_rows, "{}", case.name);
        assert!(analysis.report.read_complete);
        let read = analysis.report.runtime_read.as_deref().unwrap();
        assert_eq!(analysis.report.reference_coverage.as_deref(), Some(capture.reference_coverage()));
        assert_eq!(fixture.recovery_object_reads(), before, "{}", case.name);
        assert_eq!(capture.metrics().recovery_objects, 0);
        let rows = capture
            .records()
            .iter()
            .zip(&analysis.report.entries)
            .map(|(record, entry)| {
                let TelemetryRecord::QueryRuntime(runtime) = &record.row().record else { panic!() };
                let PageServerReadEntryIdentity::RuntimeFragment { reference, native } = &entry.identity else {
                    panic!()
                };
                reference.validate_canonical_record(read, &case.source, &record.row().record).unwrap();
                assert_eq!(native.as_ref(), &runtime.key);
                culprit_protocol::captured_snapshot::history::ReferencedRuntime {
                    reference: reference.as_ref().clone(),
                    runtime,
                }
            })
            .collect::<Vec<_>>();
        let expected = culprit_mssql::query_store::page_server_reads::report::ArchiveRead {
            source: &case.source,
            read,
            reference_coverage: capture.reference_coverage(),
            rows: &rows,
            selected_rows: capture.metrics().selected_rows,
            read_complete: true,
            definitions: None,
        }
        .explain()
        .unwrap();
        assert_eq!(serde_json::to_value(&analysis.report).unwrap(), serde_json::to_value(expected).unwrap());
        if case.name == "native_fragment" {
            let entry = &analysis.report.entries[0];
            assert_eq!(entry.executions, "9007199254740993");
            assert_eq!(
                entry
                    .explanation
                    .metrics
                    .iter()
                    .find(|metric| metric.is("view.page_server_reads.metric.last"))
                    .unwrap()
                    .text
                    .as_deref(),
                Some("9007199254740993")
            );
            assert!(entry.explanation.limitations.contains(&culprit_model::t!("view.page_server_reads.limit.origin")));
        }
    }
}

mod informational;

async fn single_fragment_with_definitions() -> Fixture {
    let case = page_server_read_evidence_cases()
        .into_iter()
        .find(|case| case.name == "single_fragment_with_definitions")
        .unwrap();
    Fixture::new(case.source, case.records).await
}

#[tokio::test]
async fn only_the_history_owner_can_project_native_page_statistics() {
    use culprit_mssql::query_store::page_server_reads::PageServers;
    use culprit_portable_roster::engine_ids::{MSSQL, POSTGRES};
    use culprit_protocol::own_remote_reads::summarizer;

    let fixture = single_fragment_with_definitions().await;
    let capture = fixture.read().await;
    let original = capture.verified_original().unwrap();
    let runtime = original
        .records()
        .iter()
        .find_map(|row| match &row.row().record {
            TelemetryRecord::QueryRuntime(runtime) => Some((row.row(), runtime)),
            _ => None,
        })
        .unwrap();
    let mut limitations = Vec::new();
    let summary = summarizer::<PageServers, _>(&MSSQL)(&[runtime], &mut limitations).unwrap();
    assert_eq!(summary.statistics().last_pages.as_deref(), Some("17"));
    assert!(summarizer::<PageServers, _>(&POSTGRES)(&[runtime], &mut limitations).is_none());
    assert!(limitations.is_empty());
}

#[tokio::test]
async fn exact_one_fragment_plan_projection_retains_the_same_pure_statistics_without_using_display_ids_as_authority() {
    let fixture = single_fragment_with_definitions().await;
    let before = fixture.recovery_object_reads();
    let capture = fixture.read().await;
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    let analysis = crate::collected_evidence::analyze_capture(&capture, Some(&NativeIdentity::new("1"))).unwrap();
    let workload = analysis.analyses[0].workload.as_ref().unwrap();
    let plan = &workload.queries[0].plans[0];
    assert_ne!(plan.id, plan.native_identity.as_ref().unwrap().plan_id, "archive display labels remain definition ids");
    let summary = plan.page_server_reads.as_ref().unwrap();
    assert_eq!(summary.statistics().last_pages.as_deref(), Some("17"));
    let mut scan: culprit_core::SnapshotDraft =
        serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    scan.workload = Some(workload.clone());
    let report: CapturedPageServerReadReport =
        culprit_mssql::own_reports::page_server_reads::explain(&scan, &[]).unwrap().unwrap();
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].executions, "1");
    assert_eq!(fixture.recovery_object_reads(), before);
}

#[tokio::test]
async fn generic_multi_fragment_plan_projection_discloses_omission_while_raw_explanations_keep_both_last_values() {
    let mut case = page_server_read_evidence_cases()
        .into_iter()
        .find(|case| case.name == "single_fragment_with_definitions")
        .unwrap();
    let mut second = case.records[0].clone();
    let TelemetryRecord::QueryRuntime(runtime) = &mut second else { panic!() };
    runtime.key.native.id = "18".into();
    runtime.page_server_reads = Some(Box::new(PageServerReadStatistics {
        availability: PageServerReadAvailability::Available,
        average_pages: Some(0.0),
        last_pages: Some("0".into()),
        minimum_pages: Some("0".into()),
        maximum_pages: Some("0".into()),
        standard_deviation_pages: Some(0.0),
    }));
    case.records.push(second);
    let fixture = Fixture::new(case.source, case.records).await;
    let before = fixture.recovery_object_reads();
    let capture = fixture.read().await;
    let analysis = crate::collected_evidence::analyze_capture(&capture, Some(&NativeIdentity::new("1"))).unwrap();
    let selected = &analysis.analyses[0];
    assert!(selected.workload.as_ref().unwrap().queries[0].plans[0].page_server_reads.is_none());
    assert!(
        selected
            .limitations
            .iter()
            .any(|limit| limit.reason == culprit_model::derived_diagnosis::CollectedAnalysisLimit::MetricNotProjected)
    );
    let runtime = fixture.read_families(&[EvidenceFamily::QueryRuntime]).await;
    let original = page_server_reads(&runtime, None).unwrap();
    let last = original
        .report
        .entries
        .iter()
        .map(|entry| {
            entry
                .explanation
                .metrics
                .iter()
                .find(|metric| metric.is("view.page_server_reads.metric.last"))
                .unwrap()
                .text
                .clone()
                .unwrap()
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(last, ["0".to_string(), "17".to_string()].into_iter().collect::<std::collections::BTreeSet<_>>());
    assert_eq!(fixture.recovery_object_reads(), before);
}

#[tokio::test]
async fn tied_clocks_keep_native_fragments_plan_outcome_and_replica_groups_independent() {
    let case = page_server_read_evidence_cases().into_iter().find(|case| case.name == "separate_fragments").unwrap();
    let fixture = Fixture::new(case.source.clone(), case.records).await;
    let before = fixture.recovery_object_reads();
    let capture = fixture.read_families(&[EvidenceFamily::QueryRuntime]).await;
    let analysis = page_server_reads(&capture, None).unwrap();
    let keys = analysis
        .report
        .entries
        .iter()
        .map(|entry| {
            let PageServerReadEntryIdentity::RuntimeFragment { native, .. } = &entry.identity else { panic!() };
            (native.native.id.clone(), native.native.qualifiers.clone())
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(keys.len(), 5);
    assert_eq!(
        keys.iter()
            .filter(|(_, dimensions)| dimensions["plan_id"] == "4"
                && dimensions["execution_type"] == "0"
                && dimensions["replica_group_id"] == "1")
            .count(),
        2
    );
    assert!(keys.iter().any(|(_, dimensions)| dimensions["execution_type"] == "3"));
    assert!(keys.iter().any(|(_, dimensions)| dimensions["replica_group_id"] == "2"));
    assert!(keys.iter().any(|(_, dimensions)| dimensions["plan_id"] == "5"));
    assert_eq!(fixture.recovery_object_reads(), before);
}

#[tokio::test]
async fn runtime_history_requires_the_selected_family_and_the_original_one_based_receipt() {
    let case = page_server_read_evidence_cases().remove(0);
    let fixture = Fixture::new(case.source, case.records).await;
    let capture = fixture.read_families(&[EvidenceFamily::QueryRuntime]).await;
    let analysis = page_server_reads(&capture, None).unwrap();
    let read = capture.history_read(TelemetryStream::QueryRuntime).unwrap();
    assert_eq!(analysis.report.runtime_read.as_deref(), Some(&read));
    assert!(capture.history_read(TelemetryStream::QueryWaits).is_err());
    assert!(capture.history_read(TelemetryStream::QueryDefinitions).is_err());
    let original = read.bind(capture.source()).unwrap();
    let record = &analysis.context.records[0];
    let reference = original.analysis_reference(record).unwrap();
    assert_eq!(reference.row_ordinal().checked_add(1), Some(record.row_ordinal));
    assert_eq!(reference.stream(), TelemetryStream::QueryRuntime);

    let mut invalid = record.clone();
    invalid.row_ordinal = 0;
    assert!(original.analysis_reference(&invalid).is_err());
    let mut invalid = record.clone();
    invalid.row_ordinal = read.captured_rows(TelemetryStream::QueryRuntime).unwrap().checked_add(1).unwrap();
    assert!(original.analysis_reference(&invalid).is_err());
    let mut invalid = record.clone();
    invalid.batch_id.push('x');
    assert!(original.analysis_reference(&invalid).is_err());
    let mut invalid = record.clone();
    invalid.native_payload_sha256 = "0".repeat(64).into();
    assert!(original.analysis_reference(&invalid).is_err());
}

#[tokio::test]
async fn missing_rows_or_publication_keep_the_original_selection_as_an_explicit_gap() {
    for unpublished in [false, true] {
        let case = page_server_read_evidence_cases().remove(0);
        let fixture = Fixture::new(case.source.clone(), case.records).await;
        if unpublished {
            fixture.unpublish();
        } else {
            fixture.remove_first_runtime();
        }
        let before = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::QueryRuntime]).await;
        assert!(!capture.is_read_complete());
        let analysis = page_server_reads(&capture, None).unwrap();
        assert_eq!(analysis.context.source, case.source);
        assert!(analysis.report.entries.is_empty());
        assert_eq!(analysis.report.source_state, Some(SourceState::Partial));
        assert!(analysis.report.limitations.contains(&culprit_model::t!("view.page_server_reads.limit.read")));
        assert_eq!(fixture.recovery_object_reads(), before);
    }
}

#[tokio::test]
async fn a_valid_postgres_runtime_cannot_authorize_sql_server_page_reads_without_definitions() {
    let (source, records) = crate::capture_fixtures::queries::query_runtime_fragment_evidence(true);
    assert_eq!(source.target.engine(), culprit_portable_roster::engine_ids::POSTGRES);
    let fixture = Fixture::new(source, records).await;
    let before = fixture.recovery_object_reads();
    let runtime = fixture.read_families(&[EvidenceFamily::QueryRuntime]).await;
    assert_eq!(runtime.records().len(), 2);
    assert!(own_reports::runtime_fragments::unpacked(&runtime).is_err());
    assert!(page_server_reads(&runtime, None).is_err());
    assert_eq!(fixture.recovery_object_reads(), before);
}

#[tokio::test]
async fn runtime_not_collected_and_unrelated_families_cannot_counterfeit_remote_page_zero() {
    let mut case = page_server_read_evidence_cases().remove(0);
    let SourceObservation::QueryHistory(history) = &mut case.source.observation else { panic!() };
    history.native_properties.remove(PageServerReadAvailability::PROPERTY);
    for row in &mut case.records {
        let TelemetryRecord::QueryRuntime(runtime) = row else { panic!() };
        runtime.page_server_reads = None;
    }
    let fixture = Fixture::new(case.source, case.records).await;
    let capture = fixture.read_families(&[EvidenceFamily::QueryRuntime]).await;
    let analysis = page_server_reads(&capture, None).unwrap();
    assert_eq!(analysis.report.entries[0].explanation.availability, PageServerReadAvailability::Unknown);
    assert!(analysis.report.entries[0].explanation.metrics.is_empty());
    let mixed = fixture.read_families(&[EvidenceFamily::QueryRuntime, EvidenceFamily::QueryWaits]).await;
    assert!(
        page_server_reads(&mixed, None).is_err(),
        "selected_rows must describe exactly the requested runtime family"
    );
}
