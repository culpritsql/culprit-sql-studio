use super::fixture::Fixture;
use culprit_core::telemetry::EngineConditionSource;
use culprit_evidence::analytical::test_support::retained::OriginalRefusal;
use culprit_model::{
    coverage::StateSourceCoverage,
    error_detail::{CollectionStop, DeliveryProblem},
    i18n::{Message, ReportText},
    identity::SharedResourceKind,
    message,
    plan::digest,
};
use culprit_mssql::dataset::IncidentFamily;
use culprit_portable_roster::engine_ids;
use culprit_protocol::{CollectionTarget, DiagnosticInputIneligibility, DiagnosticInputQualification, TelemetryStream};

use crate::capture_fixtures::{observations::memory_failure_evidence, own_reports};
use culprit_core::{
    SnapshotDraft as Snapshot, collected_resource_analysis::CollectedResourceAnalysis, evidence::EvidenceCapture,
    telemetry::*,
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::coverage::{SourceOutcome, SourceState};
use culprit_mssql::{memory_failures::MemoryFailureSnapshot, own_reports::MemoryFailureReport};

/// What Culprit itself says when it looks for a new incident in this capture.
fn can_start_an_incident(source: &CollectionDescription) -> DiagnosticInputQualification<IncidentFamily> {
    use DiagnosticInputQualification as Input;
    match diagnostic_original_input_qualification(Some(source)) {
        Input::Qualified { source: DiagnosticSourceKind::Engine(EngineConditionSource::Mssql(source)) } => {
            Input::Qualified { source }
        }
        Input::Qualified { source } => panic!("{source:?} isn't about failed requests for memory"),
        Input::Ineligible { reason } => Input::Ineligible { reason },
    }
}

fn memory_failures(capture: &EvidenceCapture) -> CollectedResourceAnalysis<MemoryFailureReport> {
    let CollectedResourceAnalysis { context, report } = own_reports::memory_failures::replayed(capture);
    CollectedResourceAnalysis { context, report: own_reports::memory_failures::only(&report).clone() }
}

fn native(source: &mut CollectionDescription) -> &mut StateSnapshotDescription {
    let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &mut source.observation else {
        panic!("snapshot fixture")
    };
    snapshot
}

fn scan(source: &CollectionDescription, records: &[TelemetryRecord]) -> Snapshot {
    let CollectionTarget::Shared(resource) = &source.target else { panic!("shared fixture") };
    let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } = &source.observation else {
        panic!("snapshot fixture")
    };
    let mut scan: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    culprit_mssql::facts::scan::set_memory_failures(
        &mut scan,
        Some(MemoryFailureSnapshot {
            source: native.sources[0].source.clone(),
            observed_from: native.observed_from.clone(),
            observed_until: native.observed_until.clone(),
            scope: source.target.measurement_scope(),
            resource: Some(resource.clone()),
            observations: records
                .iter()
                .map(|record| {
                    let TelemetryRecord::Operational(observation) = record else { panic!("native fixture") };
                    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::MssqlFact::MssqlOutOfMemory(failure),
                    )) = &observation.body
                    else {
                        panic!("OOM fixture")
                    };
                    failure.as_ref().clone()
                })
                .collect(),
        }),
    )
    .unwrap();
    scan.sources.retain(|coverage| coverage.source.as_str() != native.sources[0].source);
    scan.sources.push(SourceOutcome {
        source: culprit_model::SourceId::parse(&native.sources[0].source).expect("a valid source identifier"),
        state: native.sources[0].state,
        reason: None,
    });
    scan
}

/// The saved source has a pool, but not when its process started. A scan has no such question.
fn unknown_process_start() -> ReportText {
    let words = [message!("view.memory_failures.limit.pool_start"), message!("view.mssql_rights.server_state")];
    Message::paragraph(words.into()).into()
}

#[tokio::test]
async fn authenticated_memory_failures_reuse_scan_explanations_without_inventing_a_database_or_owner() {
    let (source, records) = memory_failure_evidence();
    let expected = {
        let snapshot = scan(&source, &records);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    }
    .sections;
    let mut expected = own_reports::memory_failures::section(&expected).unwrap().as_ref().clone();
    assert_eq!(
        expected.incident_input,
        DiagnosticInputQualification::Ineligible { reason: DiagnosticInputIneligibility::OriginalSourceUnavailable }
    );
    expected.qualify_incident_input(can_start_an_incident(&source));
    expected.limitations.push(unknown_process_start());
    let fixture = Fixture::new(source.clone(), records.clone()).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(capture.is_read_complete(), "{:?}", capture.gaps());
    let analysis = memory_failures(&capture);
    assert_eq!(serde_json::to_value(&analysis.report).unwrap(), serde_json::to_value(expected).unwrap());
    assert_eq!(analysis.context.source, source);
    assert!(analysis.context.source.target.database().is_none());
    assert_eq!(analysis.context.recovery_manifest_sha256, fixture.range.manifest_digest());
    assert_eq!(analysis.context.selected_streams, [TelemetryStream::OperationalSamples]);
    assert!(analysis.context.read_gaps.is_empty());
    assert_eq!(analysis.context.records.len(), 2);
    for record in records {
        assert!(analysis.context.records.iter().any(|row| row.row.record == record));
    }
    assert_eq!(analysis.report.entries.iter().map(|entry| entry.position).collect::<Vec<_>>(), [0, 1]);
    assert!(!serde_json::to_string(&analysis.report).unwrap().contains("future_member"), "raw evidence has one owner");
}

#[tokio::test]
async fn physical_batch_order_does_not_change_capture_positions_or_compare_native_clock_with_utc() {
    let (source, mut records) = memory_failure_evidence();
    let TelemetryRecord::Operational(observation) = &mut records[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlOutOfMemory(failure),
    )) = &mut observation.body
    else {
        panic!()
    };
    failure.event_time_without_offset = "2099-01-01T00:00:00.003".into();
    records.reverse();
    let fixture = Fixture::new(source, records).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let analysis = memory_failures(&capture);
    assert_eq!(analysis.report.entries.iter().map(|entry| entry.position).collect::<Vec<_>>(), [0, 1]);
    assert!(analysis.context.records.iter().any(|record| {
        matches!(&record.row.record, TelemetryRecord::Operational(culprit_core::Observation { body: culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(crate::capture_fixtures::MssqlFact::MssqlOutOfMemory(failure))), .. }) if failure.event_time_without_offset == "2099-01-01T00:00:00.003")
    }));
}

#[tokio::test]
async fn partial_store_read_keeps_positive_rows_and_native_source_loss_separate() {
    let (source, records) = memory_failure_evidence();
    let fixture = Fixture::new(source, records).await;
    fixture.remove_first_row(TelemetryStream::OperationalSamples);
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    assert!(!capture.is_read_complete());
    let analysis = memory_failures(&capture);
    assert_eq!(analysis.report.source_state, Some(SourceState::Partial));
    assert!(analysis.report.source_reason.is_some());
    assert_eq!(analysis.report.entries.len(), 1);
    assert_eq!(analysis.report.entries[0].position, 1);
    assert_eq!(analysis.context.records.len(), 1);
    assert!(
        analysis.context.read_gaps.iter().any(|gap| gap.reason == culprit_protocol::EvidenceGapReason::MissingRows)
    );
    let SourceObservation::Snapshot { snapshot: native, header: None, scope: None } =
        &analysis.context.source.observation
    else {
        panic!()
    };
    assert_eq!(native.sources[0].state, SourceState::Collected, "store loss cannot rewrite source collection history");
    assert_eq!(native.sources[0].records, 2);
}

#[tokio::test]
async fn unpublished_capture_does_not_produce_a_retained_failure_or_empty_history_claim() {
    let (source, records) = memory_failure_evidence();
    let fixture = Fixture::new(source, records).await;
    fixture.unpublish();
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let analysis = memory_failures(&capture);
    assert_eq!(analysis.report.source_state, Some(SourceState::Partial));
    assert!(analysis.report.entries.is_empty());
    assert!(analysis.context.records.is_empty());
    assert!(
        analysis.context.read_gaps.iter().any(|gap| gap.reason == culprit_protocol::EvidenceGapReason::NotPublished)
    );
    assert!(analysis.report.source_reason.is_some());
}

#[tokio::test]
async fn empty_unavailable_and_partial_native_reads_preserve_their_qualified_state() {
    for state in [SourceState::Empty, SourceState::Unavailable, SourceState::Partial] {
        let (mut source, records) = memory_failure_evidence();
        let retained = if state == SourceState::Partial { records } else { vec![] };
        let snapshot = native(&mut source);
        snapshot.records = retained.len() as u32;
        snapshot.sources = vec![match state {
            SourceState::Unavailable => StateSourceCoverage::unavailable(
                culprit_mssql::read_sources::resources::MEMORY_FAILURES.id.into(),
                culprit_model::error::ErrorCode::PermissionDenied,
                None,
            ),
            _ => StateSourceCoverage::observed(
                culprit_mssql::read_sources::resources::MEMORY_FAILURES.id.into(),
                retained.len() as u32,
                state != SourceState::Partial,
            ),
        }];
        let fixture = Fixture::new(source, retained).await;
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert!(capture.is_read_complete(), "{state:?}: {:?}", capture.gaps());
        let analysis = memory_failures(&capture);
        assert_eq!(analysis.report.source_state, Some(state));
        assert_eq!(analysis.report.entries.len(), if state == SourceState::Partial { 2 } else { 0 });
        assert!(
            analysis
                .report
                .limitations
                .iter()
                .any(|text| text.as_str() == culprit_model::t!("view.memory_failures.limit.retention"))
        );
    }
}

#[tokio::test]
async fn custom_source_identity_keeps_authenticated_native_coverage_without_an_engine_name_guess() {
    let (mut source, records) = memory_failure_evidence();
    source.source = "embedding-memory-observations".into();
    assert_eq!(
        native(&mut source).sources[0].source.as_str(),
        culprit_mssql::read_sources::resources::MEMORY_FAILURES.id
    );
    let expected = {
        let snapshot = scan(&source, &records);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    }
    .sections;
    let mut expected = own_reports::memory_failures::section(&expected).unwrap().as_ref().clone();
    expected.qualify_incident_input(can_start_an_incident(&source));
    expected.limitations.push(unknown_process_start());
    let fixture = Fixture::new(source.clone(), records).await;
    let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
    let analysis = memory_failures(&capture);
    assert_eq!(analysis.context.source, source);
    assert_eq!(serde_json::to_value(analysis.report).unwrap(), serde_json::to_value(expected).unwrap());
}

#[tokio::test]
async fn a_custom_collection_name_cannot_relabel_the_native_memory_failure_source() {
    let (mut source, mut records) = memory_failure_evidence();
    source.source = "embedding-memory-observations".into();
    native(&mut source).sources[0].source = "embedding-native-memory-source".into();
    for record in &mut records {
        let TelemetryRecord::Operational(observation) = record else { panic!() };
        observation.source = "embedding-native-memory-source".into();
    }
    let capture = Fixture::read_after_refusal(
        source,
        records,
        EvidenceFamily::OperationalSamples,
        OriginalRefusal::ForeignSource,
    )
    .await;
    assert_eq!(
        own_reports::memory_failures::explain(&capture).unwrap_err().detail,
        Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
    );
}

#[test]
fn a_foreign_pool_cannot_own_a_sql_server_memory_failure_record() {
    let (mut source, records) = memory_failure_evidence();
    for record in &records {
        record.validate_retained_native_row(&source).unwrap();
    }
    let CollectionTarget::Shared(resource) = &mut source.target else { panic!() };
    resource.engine = engine_ids::POSTGRES;
    for record in &records {
        OriginalRefusal::ForeignDataset.check_row(&record.validate_retained_native_row(&source).unwrap_err());
    }
    let refusal = crate::capture_fixtures::Recovery::try_capture(
        "fixture:offline-analysis",
        &digest(b"memory-failure-foreign-owner"),
        source,
        records,
        100_000,
    )
    .err()
    .expect("the writer must verify the engine before exporting the first record");
    OriginalRefusal::ForeignOwner.check(&refusal);
}

#[tokio::test]
async fn other_subjects_and_datasets_cannot_acquire_native_memory_failure_semantics() {
    for shape in ["database", "node", "other-native-engine", "other-dataset"] {
        let (mut source, mut records) = memory_failure_evidence();
        match shape {
            "database" => {
                source.target = culprit_model::identity::DatabaseIdentity::server(
                    engine_ids::MSSQL,
                    "db",
                    "fixture.invalid",
                    1433,
                    None,
                )
                .into()
            }
            "node" => {
                let CollectionTarget::Shared(resource) = &mut source.target else { panic!() };
                resource.kind = SharedResourceKind::Node;
            }
            "other-native-engine" => {
                let CollectionTarget::Shared(resource) = &mut source.target else { panic!() };
                resource.engine = engine_ids::POSTGRES;
            }
            "other-dataset" => native(&mut source).dataset = SnapshotDataset::Settings,
            _ => unreachable!(),
        }
        if matches!(shape, "other-native-engine" | "other-dataset") {
            // Header admission must reject a foreign owner even without a payload to inspect.
            let snapshot = native(&mut source);
            snapshot.records = 0;
            for coverage in &mut snapshot.sources {
                *coverage = StateSourceCoverage::collected(coverage.source.clone(), 0);
            }
            records.clear();
        }
        let family = EvidenceFamily::OperationalSamples;
        let capture = match shape {
            "other-native-engine" => Fixture::read_for_foreign_owner_refusal(source, records, family).await,
            "other-dataset" => Fixture::new(source, records).await.read_families(&[family]).await,
            _ => Fixture::read_after_refusal(source, records, family, OriginalRefusal::MssqlDataset).await,
        };
        let error = own_reports::memory_failures::explain(&capture).unwrap_err();
        assert_eq!(
            error.detail,
            Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)),
            "{shape}"
        );
    }
}

#[test]
fn a_settings_header_cannot_drop_the_original_memory_failure_rows() {
    let (mut source, records) = memory_failure_evidence();
    assert!(!records.is_empty());
    native(&mut source).dataset = SnapshotDataset::Settings;
    let schema = digest(b"memory-failure-stream-refusal");
    for roster in [
        culprit_portable_roster::builtin_subset(&[engine_ids::MSSQL]).unwrap(),
        culprit_portable_roster::builtin_roster(),
    ] {
        let refusal = crate::capture_fixtures::Recovery::try_capture_in(
            "fixture:offline-analysis",
            &schema,
            source.clone(),
            records.clone(),
            100_000,
            roster.require(&engine_ids::MSSQL).unwrap(),
        )
        .err()
        .expect("the original operational rows cannot be archived as settings");
        assert_eq!(
            refusal.detail,
            Some(culprit_model::error::ErrorDetail::CollectionStopped(CollectionStop::InvalidPage))
        );
        assert_eq!(refusal.diagnostic().unwrap().locator_in_test(), Some("telemetry.fixture.stream_matches_capture"));
    }
}

#[test]
fn relabeling_pool_failures_as_operational_cannot_mint_the_required_native_pool_authority() {
    let (mut source, records) = memory_failure_evidence();
    native(&mut source).dataset = SnapshotDataset::Operational;
    assert!(!source.partition_is_consistent());
    let error = crate::capture_fixtures::Recovery::try_capture(
        "fixture:offline-analysis",
        &digest(b"memory-failure-scope-refusal"),
        source,
        records,
        100_000,
    )
    .err()
    .expect("contradictory native authority must be refused before a canonical capture exists");
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)));
}

#[tokio::test]
async fn original_instance_qualification_and_missing_pool_process_authority_are_visible_without_hiding_failure_rows_or_recovery()
 {
    use crate::capture_fixtures::diagnostic_originals::DiagnosticOriginalCase;
    use crate::capture_fixtures::diagnostic_originals::diagnostic_original_evidence;
    for case in [
        DiagnosticOriginalCase::Memory,
        DiagnosticOriginalCase::MemoryPool,
        DiagnosticOriginalCase::MemoryAmbiguousPool,
    ] {
        let (source, records) = diagnostic_original_evidence(case);
        let fixture = Fixture::new(source.clone(), records).await;
        let opened = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        let analysis = memory_failures(&capture);
        let expected = can_start_an_incident(&source);
        assert_eq!(analysis.report.incident_input, expected);
        assert_eq!(analysis.report.incident_input_explanation, expected.explanation());
        assert_eq!(analysis.report.entries.len(), 2);
        assert_eq!(analysis.context.records.len(), 2);
        assert!(analysis.context.source.target.database().is_none());
        if case == DiagnosticOriginalCase::MemoryAmbiguousPool {
            assert_eq!(
                expected,
                DiagnosticInputQualification::Ineligible {
                    reason: DiagnosticInputIneligibility::NativeEpochUnavailable
                }
            );
            assert_eq!(analysis.report.source_state, Some(SourceState::Collected));
        } else {
            assert_eq!(expected, DiagnosticInputQualification::Qualified { source: IncidentFamily::MemoryFailures });
        }
        assert_eq!(fixture.recovery_object_reads(), opened);
    }
}
