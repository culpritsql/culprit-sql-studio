use super::fixture::Fixture;
use crate::capture_fixtures::native_failures::native_failure_evidence_cases;
use culprit_core::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_model::{error_detail::DeliveryProblem, identity::SharedResourceKind};
use culprit_protocol::{CollectionTarget, TelemetryStream};
use culprit_workspace::collected_resources;

fn snapshot(source: &CollectionDescription, records: &[TelemetryRecord]) -> Snapshot {
    let CollectionTarget::Shared(resource) = &source.target else { panic!() };
    let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } = &source.observation else {
        panic!()
    };
    let json = match resource.engine.as_str() {
        "mysql" => include_str!("../../../../fixtures/mysql-demo.report.json"),
        "postgres" => include_str!("../../../../fixtures/pg-demo.report.json"),
        "mssql" => include_str!("../../../../fixtures/mssql-demo.report.json"),
        _ => panic!("native fixture engine"),
    };
    let mut snapshot = serde_json::from_str::<culprit_core::Report>(json).unwrap().snapshot;
    let observations: Vec<_> = records
        .iter()
        .map(|record| {
            let TelemetryRecord::Operational(observation) = record else { panic!() };
            observation.clone()
        })
        .collect();
    let fact = culprit_core::facts::EngineFact::native_failures_from_observations(
        resource.engine.clone(),
        native.sources[0].source.clone(),
        native.observed_from.clone(),
        native.observed_until.clone(),
        Some(resource.clone()),
        &observations,
    )
    .unwrap();
    snapshot.set_native_failures_fact(Some(fact));
    snapshot.sources.retain(|source| source.source.as_str() != native.sources[0].source);
    snapshot.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(&native.sources[0].source).expect("a valid source identifier"),
        state: native.sources[0].state,
        reason: None,
    });
    snapshot
}

#[tokio::test]
async fn shared_native_errors_reuse_scan_diagnoses_without_provider_credentials_or_query_owner_joins() {
    for (source, records) in native_failure_evidence_cases() {
        let mut expected = {
            let snapshot = snapshot(&source, &records);
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
        .sections
        .native_failures()
        .cloned()
        .unwrap();
        expected.qualify_incident_input(diagnostic_original_input_qualification(Some(&source)));
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(capture.is_read_complete(), "{:?}", capture.gaps());
        let result = collected_resources::native_failures(&capture).unwrap();
        assert_eq!(serde_json::to_value(&result.report).unwrap(), serde_json::to_value(expected).unwrap());
        assert_eq!(result.context.source, source);
        assert!(result.context.source.target.database().is_none());
        assert_eq!(result.context.recovery_manifest_sha256, fixture.range.manifest_digest());
        assert_eq!(result.context.records.len(), records.len());
        assert_eq!(
            result.report.entries.iter().map(|entry| entry.position).collect::<Vec<_>>(),
            (0..records.len() as u32).collect::<Vec<_>>()
        );
        for row in records {
            let canonical = ExportedRecord::new(&source, capture.capture(), row).unwrap();
            assert!(result.context.records.iter().any(|actual| actual.row == canonical));
        }
        let serialized_report = serde_json::to_string(&result.report).unwrap();
        assert!(!serialized_report.contains("statement\":"), "original native rows have a single output owner");
    }
}

#[tokio::test]
async fn store_row_loss_is_partial_without_rewriting_the_native_sources_history() {
    for (source, records) in native_failure_evidence_cases() {
        let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } = &source.observation else {
            panic!()
        };
        let expected_native = native.clone();
        let fixture = Fixture::new(source, records.clone()).await;
        fixture.remove_first_row(TelemetryStream::OperationalSamples);
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let result = collected_resources::native_failures(&capture).unwrap();
        assert_eq!(result.report.source_state, Some(SourceState::Partial));
        assert!(result.report.source_reason.is_some());
        assert_eq!(result.report.entries.len(), records.len() - 1);
        assert_eq!(result.report.entries[0].position, 1);
        assert!(!result.context.read_gaps.is_empty());
        let SourceObservation::Snapshot { snapshot: actual_native, header: None, scope: None } =
            &result.context.source.observation
        else {
            panic!()
        };
        assert_eq!(actual_native, &expected_native);
    }
}

#[tokio::test]
async fn an_unpublished_capture_keeps_source_and_store_unknowns_visible_without_invented_events() {
    for (source, records) in native_failure_evidence_cases() {
        let fixture = Fixture::new(source, records).await;
        fixture.unpublish();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let result = collected_resources::native_failures(&capture).unwrap();
        assert!(result.report.entries.is_empty());
        assert_eq!(result.report.source_state, Some(SourceState::Partial));
        assert!(result.report.source_reason.is_some());
        assert!(result.context.records.is_empty());
        assert_eq!(result.context.read_gaps[0].reason, culprit_protocol::EvidenceGapReason::NotPublished);
    }
}

#[tokio::test]
async fn wrong_dataset_or_resource_kind_cannot_acquire_native_error_semantics() {
    for (mut source, records) in native_failure_evidence_cases() {
        let CollectionTarget::Shared(resource) = &mut source.target else { panic!() };
        resource.kind = SharedResourceKind::Pool;
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert_eq!(
            collected_resources::native_failures(&capture).unwrap_err().detail,
            Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema))
        );
        let CollectionTarget::Shared(resource) = &mut source.target else { panic!() };
        resource.kind = SharedResourceKind::Instance;
        let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } = &mut source.observation
        else {
            panic!()
        };
        native.dataset = SnapshotDataset::Operational;
        let fixture = Fixture::new(source, records).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert_eq!(
            collected_resources::native_failures(&capture).unwrap_err().detail,
            Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema))
        );
    }
}
