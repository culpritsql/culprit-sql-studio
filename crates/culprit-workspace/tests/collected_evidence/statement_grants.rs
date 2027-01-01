use super::*;
use culprit_evidence::analytical::test_support::retained::OriginalRefusal;
use culprit_model::{
    CaptureIdentity,
    error_detail::{CollectionStop, DeliveryProblem},
    identity::SharedResourceKind,
    native_counters::{CounterUnit, NativeCounterSample},
};
use culprit_mssql_portable::reports::statements::StatementGrantReport;
use culprit_protocol::{CollectionTarget, SourcePartition, TelemetryStream};

use crate::capture_fixtures::{
    mssql_test_ext::{MssqlFact, StatementGrantSnapshot},
    own_reports,
    statement_grants::StatementGrantCase,
};
use culprit_core::collected_resource_analysis::CollectedResourceAnalysis;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use culprit_model::coverage::SourceState;

const FAMILY: &[EvidenceFamily] = &[EvidenceFamily::OperationalSamples];

fn original_wrapper(capture: &culprit_core::evidence::EvidenceCapture) -> StatementGrantSnapshot {
    StatementGrantSnapshot {
        capture: capture.capture().clone(),
        description: capture.source().clone(),
        observations: capture
            .records()
            .iter()
            .map(|record| {
                let TelemetryRecord::Operational(row) = &record.row().record else { panic!() };
                let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    MssqlFact::MssqlStatementGrants(grant),
                )) = &row.body
                else {
                    panic!()
                };
                grant.as_ref().clone()
            })
            .collect(),
    }
}

fn native_rows_are_referenced_once(
    analysis: &CollectedResourceAnalysis<StatementGrantReport>,
    original: &StatementGrantSnapshot,
) {
    for entry in &analysis.report.entries {
        assert_eq!(entry.snapshot_key, original.key().unwrap());
        assert!(original.observations.iter().any(|row| row.context.identity == entry.identity
            && row.context.identity.row_name().unwrap().into_text() == entry.observation_key));
    }
    assert_eq!(analysis.context.source, original.description);
    assert_eq!(analysis.context.capture, original.capture);
}

#[tokio::test]
async fn archived_native_entries_reuse_the_scan_view_with_exact_capture_context_and_no_workload_join() {
    for (_, source, records) in crate::capture_fixtures::statement_grants::statement_grant_evidence_cases() {
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let before = fixture.recovery_object_reads();
        let capture = fixture.read_families(FAMILY).await;
        crate::capture_fixtures::statement_grants::assert_statement_grant_capture(&capture, &source, &records);
        let analysis = own_reports::statement_grants::unpacked(&capture).unwrap();
        let original = original_wrapper(&capture);
        let pure = culprit_mssql::plan_cache::grants_report::explain(
            std::slice::from_ref(&original),
            &analysis.report.sources,
            true,
        )
        .unwrap();
        assert_eq!(serde_json::to_value(&pure).unwrap(), serde_json::to_value(&analysis.report).unwrap());
        assert_eq!(
            serde_json::to_value(&analysis).unwrap(),
            serde_json::json!({"context": &analysis.context, "report": &pure})
        );
        assert_eq!(analysis.context.records.len(), records.len());
        assert_eq!(analysis.report.entries.len(), records.len());
        assert!(analysis.context.read_gaps.is_empty());
        native_rows_are_referenced_once(&analysis, &original);
        assert_eq!(fixture.recovery_object_reads(), before);
        let report = serde_json::to_value(&analysis.report).unwrap();
        assert!(report.get("workload").is_none() && report.get("findings").is_none());
        assert!(!serde_json::to_string(&report).unwrap().contains("MAX_GRANT_PERCENT"));
    }
}

#[tokio::test]
async fn a_missing_warehouse_row_retains_other_entries_and_the_unchanged_native_header() {
    let (source, records) =
        crate::capture_fixtures::statement_grants::statement_grant_evidence(StatementGrantCase::Complete);
    let fixture = Fixture::new(source.clone(), records).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(FAMILY).await;
    assert!(!capture.is_read_complete());
    let analysis = own_reports::statement_grants::unpacked(&capture).unwrap();
    assert_eq!(analysis.report.entries.len(), 1);
    assert_eq!(analysis.report.sources[0].state, SourceState::Partial);
    assert_eq!(analysis.report.reads[0].coverage[0].state, SourceState::Collected);
    assert_eq!(analysis.report.reads[0].coverage[0].records, 2);
    assert!(!analysis.report.reads[0].read_complete);
    assert_eq!(analysis.context.source, source);
    assert!(!analysis.context.read_gaps.is_empty());
    assert_eq!(
        analysis.report.entries[0]
            .metrics
            .iter()
            .find(|metric| metric.is("check.memory_grant.metric.runs"))
            .unwrap()
            .text
            .as_deref(),
        Some("9007199254740993")
    );
    native_rows_are_referenced_once(&analysis, &original_wrapper(&capture));
}

#[tokio::test]
async fn a_preview_gap_requires_opt_in_whole_batch_recovery_without_inventing_native_or_current_authority() {
    let (source, records) =
        crate::capture_fixtures::statement_grants::statement_grant_evidence(StatementGrantCase::LargeStatement);
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    let before = fixture.recovery_object_reads();
    let capture = fixture.read_families(FAMILY).await;
    let preview = own_reports::statement_grants::unpacked(&capture).unwrap();
    assert_eq!(preview.report.entries.len(), 1);
    assert_eq!(fixture.recovery_object_reads(), before);
    let full = fixture.read_families_with_recovery(FAMILY, RecoveryPayloadBudget::default()).await;
    crate::capture_fixtures::statement_grants::assert_statement_grant_capture(&full, &source, &records);
    let complete = own_reports::statement_grants::unpacked(&full).unwrap();
    assert_eq!(complete.report.entries.len(), 2);
    assert!(complete.report.reads[0].read_complete);
    assert_eq!(complete.context.source, source);
    assert_eq!(full.metrics().recovery_objects, 1);
    assert_eq!(fixture.recovery_object_reads(), before + 1);
    native_rows_are_referenced_once(&complete, &original_wrapper(&full));
}

#[tokio::test]
async fn an_unpublished_capture_produces_an_explicit_incomplete_section_without_claiming_empty_memory_demand() {
    let (source, records) =
        crate::capture_fixtures::statement_grants::statement_grant_evidence(StatementGrantCase::Complete);
    let fixture = Fixture::new(source.clone(), records).await;
    fixture.unpublish();
    let capture = fixture.read_families(FAMILY).await;
    let analysis = own_reports::statement_grants::unpacked(&capture).unwrap();
    assert!(analysis.report.entries.is_empty());
    assert_eq!(analysis.context.source, source);
    assert!(!analysis.context.read_gaps.is_empty());
    assert_eq!(analysis.report.sources[0].state, SourceState::Partial);
    assert!(!analysis.report.reads[0].read_complete);
}

#[tokio::test]
async fn wrong_dataset_family_subject_partition_or_native_fact_is_not_cached_grant_evidence() {
    let (source, records) =
        crate::capture_fixtures::statement_grants::statement_grant_evidence(StatementGrantCase::Complete);
    let fixture = Fixture::new(source, records).await;
    let wrong = fixture.read_families(&[EvidenceFamily::TuningObservations]).await;
    assert_eq!(
        own_reports::statement_grants::unpacked(&wrong).unwrap_err().detail,
        Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)),
    );
    for change in 0..4 {
        let (mut source, mut records) =
            crate::capture_fixtures::statement_grants::statement_grant_evidence(StatementGrantCase::Complete);
        match change {
            0 => {
                let SourceObservation::Snapshot { snapshot: description, header: None, scope: None } =
                    &mut source.observation
                else {
                    panic!()
                };
                description.dataset = SnapshotDataset::StatementCounters;
            }
            1 => {
                let (shared, _) =
                    crate::common::collector::shared_resource(SharedResourceKind::Instance, "native-instance");
                let CollectionTarget::Shared(mut resource) = shared.target else { panic!() };
                // This is a well-formed source partition with the wrong analytical subject. A foreign-engine
                // target is rejected earlier at native export, covered separately below.
                resource.engine = source.target.engine();
                source.target = CollectionTarget::Shared(resource);
            }
            2 => source.partition = SourcePartition::Target,
            _ => {
                let TelemetryRecord::Operational(row) = &mut records[0] else { panic!() };
                // A portable gauge is valid on its own but cannot stand in for a cached grant.
                row.body = culprit_core::ObservationBody::CounterSample(NativeCounterSample::gauge(
                    "unrelated-native-counter",
                    1,
                    CounterUnit::Count,
                    culprit_model::MeasurementScope::Database,
                    "unrelated_native_view",
                    "native_value",
                ));
            }
        }
        // A read of statement counters holds nothing but these on any engine. That rule comes before SQL Server's own.
        let refusal = if change == 0 { OriginalRefusal::UnscopedSample } else { OriginalRefusal::MssqlDataset };
        let wrong = Fixture::read_after_refusal(source, records, EvidenceFamily::OperationalSamples, refusal).await;
        let expected = if change <= 1 { DeliveryProblem::UnsupportedSchema } else { DeliveryProblem::Integrity };
        assert_eq!(
            own_reports::statement_grants::unpacked(&wrong).unwrap_err().detail,
            Some(culprit_model::error::ErrorDetail::Delivery(expected)),
            "case {change}",
        );
    }
}

#[test]
fn a_foreign_engine_target_cannot_be_exported_under_the_original_native_cache_member() {
    let (mut source, records) =
        crate::capture_fixtures::statement_grants::statement_grant_evidence(StatementGrantCase::Complete);
    let capture = CaptureIdentity { observation_id: "original-grant-read".into(), revision: None };
    assert!(ExportedRecord::new(&source, &capture, records[0].clone()).is_ok());
    let (shared, _) = crate::common::collector::shared_resource(SharedResourceKind::Instance, "native-instance");
    assert_ne!(shared.target.engine(), source.target.engine());
    source.target = shared.target;
    assert!(!source.partition_is_consistent());
    let error = ExportedRecord::new(&source, &capture, records[0].clone()).unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)));
}
