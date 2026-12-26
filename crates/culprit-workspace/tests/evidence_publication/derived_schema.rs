use culprit_core::evidence::Envelope;

use culprit_core::telemetry::{ExportedRecord, SourceObservation};
use culprit_evidence::analytical::{
    self, RowProjection,
    catalog::{LogicalCatalog, PhysicalCatalog},
    schema::ProjectedRow,
    test_support::JsonProjection,
};
use culprit_evidence::delivery::recovery::reopen;
use culprit_model::{
    ActivityKey,
    derived_diagnosis::{DerivedAttributionStatus, DerivedParticipantRole, DerivedSessionState},
    identity::NativeActivityIdentity,
    plan::ActivityClient,
};
use culprit_protocol::derived_diagnosis::participants::{
    DerivedActor, DerivedParticipant, DerivedSighting, DerivedSightingWait, DerivedStatement, DerivedWhen,
};
use culprit_protocol::derived_diagnosis::{DERIVED_DIAGNOSIS_SOURCE, DerivedDiagnosisDescription, JUDGED_INPUT};
use culprit_protocol::{NativeRecordIdentity, TelemetryStream};
use serde_json::{Value, json};

#[test]
fn every_derived_row_rejects_labels_that_differ_from_the_authenticated_analysis_header() {
    let roster = culprit_portable_roster::builtin_roster();
    let (source, output) = crate::capture_fixtures::derived_diagnoses::derived_diagnosis_output(false, false);
    let capture = crate::capture_fixtures::fixture().0.capture;
    for mut record in output.into_records::<culprit_core::telemetry::TelemetryRecord>() {
        assert!(
            ExportedRecord::new_in(&source, &capture, record.clone(), roster.require(&source.target.engine()).unwrap())
                .is_ok()
        );
        let display = match &mut record {
            culprit_core::telemetry::TelemetryRecord::DerivedIncident(row) => &mut row.display,
            culprit_core::telemetry::TelemetryRecord::DerivedFinding(row) => &mut row.display,
            culprit_core::telemetry::TelemetryRecord::DerivedChange(row) => &mut row.display,
            _ => unreachable!(),
        };
        display.connection_alias = "Another approved resource alias".into();
        assert!(
            ExportedRecord::new_in(&source, &capture, record, roster.require(&source.target.engine()).unwrap())
                .is_err()
        );
    }
}

#[tokio::test]
async fn derived_projection_is_dispatched_by_the_same_catalog_and_keeps_partial_and_shared_scope_explicit() {
    let roster = culprit_portable_roster::builtin_roster();
    let catalog = LogicalCatalog::new().unwrap();
    let cases = crate::capture_fixtures::derived_diagnoses::derived_diagnosis_evidence_cases();
    assert_eq!(cases.len(), 3);
    for (source, records) in cases {
        let recovery = crate::capture_fixtures::Recovery::capture(
            "logical:gold",
            catalog.digest(),
            source.clone(),
            records.clone(),
            1,
        );
        let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
        let SourceObservation::DerivedDiagnosis(header) = &source.observation else { panic!() };
        for record in records {
            let row = ExportedRecord::new_in(
                &source,
                &range.manifest().capture,
                record,
                roster.require(&source.target.engine()).unwrap(),
            )
            .unwrap();
            let input = Envelope::committed(&range, &row.batch_id).unwrap().input(1, &row).unwrap();
            let schema = catalog.get(row.record.stream()).unwrap();
            let values = schema.project(&input).unwrap();
            let logical = schema
                .columns()
                .iter()
                .zip(&values)
                .map(|(column, value)| (column.name.clone(), value.clone()))
                .collect();
            crate::capture_fixtures::derived_diagnoses::assert_derived_projection(&logical, &row.record);
            let encoded: Value = serde_json::from_slice(&schema.encode(&values).unwrap()).unwrap();
            assert_eq!(encoded["InputReadComplete"], header.input_read_complete);
            assert_eq!(
                serde_json::from_str::<Value>(encoded["ChangeEvaluations"].as_str().unwrap()).unwrap(),
                serde_json::to_value(&header.change_evaluations).unwrap()
            );
            assert_eq!(
                serde_json::from_str::<Value>(encoded["FindingEvaluations"].as_str().unwrap()).unwrap(),
                serde_json::to_value(&header.finding_evaluations).unwrap()
            );
            assert_eq!(
                serde_json::from_str::<Value>(encoded["ContextIssues"].as_str().unwrap()).unwrap(),
                serde_json::to_value(&header.context_issues).unwrap()
            );
            let seen_from = match &row.record {
                culprit_core::telemetry::TelemetryRecord::DerivedIncident(incident) => {
                    incident.entry.first_seen_at.as_str()
                }
                _ => header.observed_from.as_str(),
            };
            let seen_from = chrono::DateTime::parse_from_rfc3339(seen_from).unwrap();
            let stored = encoded["OriginalObservedFrom"].as_str().unwrap();
            assert_eq!(chrono::DateTime::parse_from_rfc3339(stored).unwrap(), seen_from);
            let restored: Value = serde_json::from_str(encoded["Details"].as_str().unwrap()).unwrap();
            assert_eq!(restored, serde_json::to_value(&row.record).unwrap()["data"]);
            assert_eq!(encoded["DefinitionPayloads"], "[]");
        }
    }
}
/// The views read these columns so that they don't have to open the description of every publication. A column that says
/// something else than the description would be a second truth.
#[tokio::test]
async fn the_publication_of_an_analysis_says_in_columns_what_its_description_says() {
    let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
    let schema = catalog.publication();
    let analyses = crate::capture_fixtures::derived_diagnoses::derived_diagnosis_evidence_cases();
    let reads = crate::capture_fixtures::blocking::blocking_evidence_cases();
    for (source, records) in reads.into_iter().take(1).chain(analyses) {
        let recovery =
            crate::capture_fixtures::Recovery::capture("logical:gold", catalog.digest(), source, records.clone(), 1);
        let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
        let row = analytical::publication::input(&catalog, &range).unwrap();
        let row: Value = serde_json::from_slice(&schema.encode(&schema.project(&row).unwrap()).unwrap()).unwrap();
        let delivered = records.iter().filter(|record| record.stream().delivery_required()).count();
        assert_eq!(row["DeliveredRows"], json!(delivered));
        let described: Value = serde_json::from_str(row["SourceDescription"].as_str().unwrap()).unwrap();
        let described = &described["observation"]["data"];
        let of_an_analysis = [
            ("ConnectionAlias", &described["display"]["connection_alias"]),
            ("DatabaseName", &described["display"]["database_name"]),
            ("Environment", &described["display"]["environment"]),
            ("JudgedSourceId", &described["inputs"][usize::from(JUDGED_INPUT)]["capture"]["source_scope_id"]),
            ("AnalysisId", &described["analysis_id"]),
            ("RulesVersion", &described["rules_version"]),
        ];
        for (column, said) in of_an_analysis {
            assert_eq!(&row[column], said, "{column}");
        }
        let instant = |value: &Value| value.as_str().map(|at| chrono::DateTime::parse_from_rfc3339(at).unwrap());
        assert_eq!(instant(&row["JudgedReadUntil"]), instant(&described["judged_read_until"]));
        assert_eq!(instant(&row["RecordedAt"]), instant(&described["recorded_at"]));
        let list = |column: &str| row[column].as_str().map(|text| serde_json::from_str::<Value>(text).unwrap());
        assert_eq!(list("OutputCoverage").unwrap_or_default(), described["output_coverage"]);
        assert_eq!(list("Analyzer").unwrap_or_default(), described["analyzer"]);
        let is_analysis = row["SourceName"] == DERIVED_DIAGNOSIS_SOURCE;
        let conclusive = is_analysis.then(|| {
            let description: DerivedDiagnosisDescription = serde_json::from_value(described.clone()).unwrap();
            json!(description.finding_evaluations.conclusive_checks(description.left_out.as_ref()))
        });
        assert_eq!(list("ConclusiveChecks"), conclusive, "a view decides by it whether an older finding is gone");
        assert_eq!(!row["JudgedSourceId"].is_null(), is_analysis, "a read of a database judges nothing");
    }
}

#[test]
fn every_derived_table_requires_the_common_developer_contract_and_does_not_modify_raw_field_schemas() {
    let catalog = LogicalCatalog::new().unwrap();
    assert_eq!(
        catalog.schemas().count(),
        TelemetryStream::ALL.into_iter().filter(|stream| stream.delivery_required()).count()
    );
    for (stream, name) in [
        (TelemetryStream::DerivedIncidents, "CulpritIncidentsV1"),
        (TelemetryStream::DerivedFindings, "CulpritFindingsV1"),
        (TelemetryStream::DerivedChanges, "CulpritChangesV1"),
    ] {
        assert_eq!(catalog.get(stream).unwrap().table(), name);
    }
    let schema = catalog.get(TelemetryStream::DerivedIncidents).unwrap();
    for name in [
        "VictimSummary",
        "AttributionStatus",
        "Participants",
        "WaitEdges",
        "SharedWaits",
        "ResponsibleParts",
        "Headline",
        "Claims",
        "DeveloperAction",
        "Verification",
        "OriginalReference",
        "InputReferences",
        "Details",
    ] {
        assert!(schema.fields().iter().any(|field| field.name == name), "{name}");
    }
    let native = catalog.get(TelemetryStream::OperationalSamples).unwrap();
    assert_eq!(native.table(), "CulpritOperationalV1");
    assert!(!native.fields().iter().any(|field| field.name == "VictimSummary"));
    assert!(schema.project(&ProjectedRow::default()).is_err());
    let incomplete = ProjectedRow::from_cells([("VictimSummary", json!("Unknown original victim"))]).unwrap();
    assert!(
        schema.project(&incomplete).is_err(),
        "required authority and independent fields cannot be filled by a label"
    );
}

#[test]
fn authenticated_unresolved_revision_exposes_unopened_ancestry_without_claiming_analyzed_query_evidence() {
    let roster = culprit_portable_roster::builtin_roster();
    let (mut source, mut output) = crate::capture_fixtures::derived_diagnoses::unresolved_derived_diagnosis_output();
    assert_eq!(output.incidents[0].entry.analysis, culprit_protocol::DiagnosticAnalysisStatus::Unresolved);
    let original = output.incidents[0].entry.evidence[0].reference.clone().unwrap();
    let revision = output.incidents[0].revision_reference.clone();
    output.description.inputs.retain(|input| input.capture == revision.capture_ref());
    output.description.counts =
        culprit_model::derived_diagnosis::DerivedDiagnosisCounts { incidents: 1, findings: 0, changes: 0 };
    output.description.analysis_id = output.description.expected_analysis_id().unwrap();
    output.findings.clear();
    output.changes.clear();
    output.incidents[0].analysis_id = output.description.analysis_id.clone();
    output.incidents[0].case.participants = Default::default();
    assert!(!output.description.contains_capture_for(&original));
    assert!(output.validate().is_ok());
    source.observation = SourceObservation::DerivedDiagnosis(Box::new(output.description.clone()));
    let capture = crate::capture_fixtures::fixture().0.capture;
    let row = ExportedRecord::new_in(
        &source,
        &capture,
        output.clone().into_records::<culprit_core::telemetry::TelemetryRecord>().next().unwrap(),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let culprit_core::telemetry::TelemetryRecord::DerivedIncident(incident) = row.record else { panic!() };
    assert_eq!(incident.entry.original, Some(revision.clone()));
    assert_eq!(incident.entry.evidence[0].reference, Some(original.clone()));
    assert!(incident.case.participants.is_empty());
    let unread = culprit_model::plan::DefinitionPayload::Unavailable {
        reason: culprit_model::plan::PayloadUnavailable::NotCollected,
    };
    let affected = |receipt| {
        let statement = DerivedStatement::new(unread.clone());
        DerivedParticipant::without_session(statement, DerivedWhen::Unknown, None, receipt)
    };
    let participants = &mut output.incidents[0].case.participants;
    participants.add(affected(revision)).unwrap();
    assert!(output.validate().is_ok());
    output.incidents[0].case.participants.add(affected(original)).unwrap();
    assert!(output.validate().is_err(), "what shows a participant must be one of the captures that were read");
}

/// Both stores write the row that this schema encodes, so what is missing here is missing in each of them.
#[tokio::test]
async fn a_session_without_sql_reaches_the_row_of_a_store_with_its_client_and_what_it_waited_for() {
    let (source, mut output) = crate::capture_fixtures::derived_diagnoses::derived_diagnosis_output(false, false);
    let incident = &mut output.incidents[0];
    let mut evidence = incident.case.participants.entries[0].evidence[0].clone();
    let named = |id: &str| NativeActivityIdentity { id: id.into(), generation: "g1".into() };
    let key = ActivityKey { session: named("73"), request: Some(named("0")), transaction: None };
    evidence.native_key = NativeRecordIdentity::Activity(key.clone());
    let when = DerivedWhen::look("2020-01-01T12:00:00Z");
    let actor = Some(DerivedActor::Activity(key));
    let mut waiting = DerivedParticipant::new(actor, when, [DerivedParticipantRole::Affected]);
    waiting.client = Some(ActivityClient {
        application: Some("orders-worker".into()),
        user: Some("orders_app".into()),
        host: Some("orders-host".into()),
    });
    waiting.sightings.push(DerivedSighting {
        observed_at: "2020-01-01T12:00:00Z".into(),
        waited: Some(true),
        state: Some(DerivedSessionState::Waiting),
        native_state: None,
        command: None,
        database: None,
        elapsed_ms: None,
        last_request_started_ms: None,
        last_request_ended_ms: None,
        logged_in_ms: None,
        reserved_memory_bytes: None,
        held: None,
        wait: Some(DerivedSightingWait { wait_type: Some("LCK_M_X".into()), resources: vec![], elapsed_ms: None }),
        waiters: None,
        transaction: None,
        evidence,
    });
    incident.case.participants = Default::default();
    incident.case.participants.add(waiting).unwrap();
    output.validate().unwrap();

    let catalog = LogicalCatalog::new().unwrap();
    let records: Vec<_> = output.into_records::<culprit_core::telemetry::TelemetryRecord>().collect();
    let recovery = crate::capture_fixtures::Recovery::capture(
        "logical:gold",
        catalog.digest(),
        source.clone(),
        records.clone(),
        1,
    );
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let engine = culprit_portable_roster::builtin_roster();
    let engine = engine.require(&source.target.engine()).unwrap();
    let row = ExportedRecord::new_in(&source, &range.manifest().capture, records[0].clone(), engine).unwrap();
    let schema = catalog.get(TelemetryStream::DerivedIncidents).unwrap();
    let projected =
        schema.project(&Envelope::committed(&range, &row.batch_id).unwrap().input(1, &row).unwrap()).unwrap();
    let encoded: Value = serde_json::from_slice(&schema.encode(&projected).unwrap()).unwrap();
    let participants = encoded["Participants"].as_str().unwrap();
    for shown in ["73", "orders-worker", "orders_app", "orders-host", "LCK_M_X", "\"statements\":[]"] {
        assert!(participants.contains(shown), "{shown}: {participants}");
    }
}

#[test]
fn capture_wide_findings_keep_mandatory_capture_authority_without_dummy_rows_or_unproved_causes() {
    let (_, mut output) = crate::capture_fixtures::derived_diagnoses::derived_diagnosis_output(false, false);
    output.findings[0].inputs.clear();
    assert!(output.validate().is_ok(), "the fully authenticated input captures remain declared in the header");
    let known = std::mem::replace(&mut output.findings[0].case.status, DerivedAttributionStatus::StatementConfirmed);
    assert!(output.validate().is_err(), "capture-wide basis does not establish a cause without its own evidence");
    output.findings[0].case.status = known;
    output.description.output_coverage.changes =
        culprit_model::derived_diagnosis::DerivedOutputCoverage::ContextUnavailable {
            reason: culprit_model::derived_diagnosis::DerivedOutputGap::CatalogComparisonUnavailable,
        };
    assert!(output.validate().is_err(), "unavailable comparison cannot carry a manufactured change row");
    output.changes.clear();
    output.description.counts.changes = 0;
    assert!(output.validate().is_ok());
    assert!(!output.description.output_coverage.limitations().is_empty());
}

#[test]
fn an_incident_entry_original_is_the_revision_receipt_not_its_native_ancestry() {
    let (_, mut output) = crate::capture_fixtures::derived_diagnoses::unresolved_derived_diagnosis_output();
    assert_eq!(output.incidents[0].entry.original.as_ref(), Some(&output.incidents[0].revision_reference));
    assert!(output.validate().is_ok());
    output.incidents[0].entry.original = output.incidents[0].entry.evidence[0].reference.clone();
    assert!(output.validate().is_err());
}

#[tokio::test]
async fn zero_finding_rows_retain_locked_and_partial_evaluation_in_the_same_authenticated_range_header() {
    use culprit_model::derived_diagnosis::DerivedContextIssue;
    use culprit_protocol::derived_diagnosis::DerivedFindingEvaluations;
    let (mut source, mut output) = crate::capture_fixtures::derived_diagnoses::derived_diagnosis_output(false, false);
    output.incidents.clear();
    output.findings.clear();
    output.changes.clear();
    output.description.counts = Default::default();
    output.description.finding_evaluations =
        DerivedFindingEvaluations { assessment_count: 2, omitted_assessments: 2, ..Default::default() };
    output.description.context_issues = vec![DerivedContextIssue::PartialCatalog];
    output.description.analysis_id = output.description.expected_analysis_id().unwrap();
    output.validate().unwrap();
    source.observation = SourceObservation::DerivedDiagnosis(Box::new(output.description.clone()));
    let catalog = LogicalCatalog::new().unwrap();
    let recovery =
        crate::capture_fixtures::Recovery::capture("logical:gold", catalog.digest(), source.clone(), vec![], 1);
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let SourceObservation::DerivedDiagnosis(restored) = &range.manifest().source.observation else { panic!() };
    assert_eq!(**restored, output.description);
    assert_eq!(restored.counts.findings, 0);
    assert_eq!(restored.display.connection_alias, "Orders production");
    assert_eq!(restored.display.database_name, None, "an absent approved name stays unknown even with zero rows");
    assert_eq!(restored.finding_evaluations.omitted_assessments, 2);
    assert!(restored.input_read_complete);
    assert!(!restored.limitations().is_empty());
}

#[tokio::test]
async fn zero_change_rows_retain_settings_only_evaluation_through_the_same_range_header() {
    use culprit_model::derived_diagnosis::{
        DerivedCatalogProvenance, DerivedDiagnosisCounts, DerivedInputRole, DerivedOutputCoverage,
    };
    use culprit_protocol::derived_diagnosis::DerivedChangeEvaluation;
    let (mut source, mut output) = crate::capture_fixtures::derived_diagnoses::derived_diagnosis_output(false, false);
    output.incidents.clear();
    output.findings.clear();
    output.changes.clear();
    output.description.counts = DerivedDiagnosisCounts::default();
    let mut previous = output.description.inputs[0].clone();
    previous.capture.capture.observation_id.push_str("-settings-before");
    previous.role = DerivedInputRole::Catalog;
    previous.catalog = Some(DerivedCatalogProvenance {
        observed_from: "2020-01-01T10:00:00Z".into(),
        observed_until: "2020-01-01T10:00:01Z".into(),
        native_time: None,
    });
    let mut current = previous.clone();
    current.capture.capture.observation_id.push_str("-after");
    current.catalog.as_mut().unwrap().observed_from = "2020-01-01T11:00:00Z".into();
    current.catalog.as_mut().unwrap().observed_until = "2020-01-01T11:00:01Z".into();
    output.description.inputs = vec![previous, current];
    output.description.change_evaluations = vec![DerivedChangeEvaluation::Settings {
        previous_input: 0,
        current_input: 1,
        observed_after: "2020-01-01T10:00:00Z".into(),
        observed_until: "2020-01-01T11:00:01Z".into(),
    }];
    output.description.output_coverage.changes = DerivedOutputCoverage::Evaluated;
    output.description.analysis_id = output.description.expected_analysis_id().unwrap();
    output.validate().unwrap();
    source.observation = SourceObservation::DerivedDiagnosis(Box::new(output.description.clone()));
    let catalog = LogicalCatalog::new().unwrap();
    let recovery = crate::capture_fixtures::Recovery::capture("logical:gold", catalog.digest(), source, vec![], 1);
    let range = reopen(&recovery, &recovery.manifest.range_id).await.unwrap();
    let SourceObservation::DerivedDiagnosis(header) = &range.manifest().source.observation else { panic!() };
    assert_eq!(header.change_evaluations, output.description.change_evaluations);
    assert_eq!(header.counts.changes, 0);
    assert!(!header.limitations().is_empty());
}
