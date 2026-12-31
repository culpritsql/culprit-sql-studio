use super::*;
use crate::{Cli, Command};
use clap::Parser;
use culprit_model::t;

#[test]
fn ordinary_incident_request_requires_database_time_and_archive_config_but_no_manual_hash_or_source_credentials() {
    let cli = Cli::try_parse_from([
        "culprit",
        "incident",
        "orders",
        "--around",
        "2020-01-01T12:00:00Z",
        "--config",
        "archive.json",
    ])
    .unwrap();
    let Command::Incident(args) = cli.command else { panic!() };
    assert_eq!(args.resource, "orders");
    assert_eq!(args.around, "2020-01-01T12:00:00Z");
    assert!(Cli::try_parse_from(["culprit", "incident", "orders", "--config", "archive.json"]).is_err());
    assert!(Cli::try_parse_from(["culprit", "incident", "orders", "--around", "2020-01-01T12:00:00Z"]).is_err());
    assert!(
        Cli::try_parse_from([
            "culprit",
            "incident",
            "orders",
            "--around",
            "2020-01-01T12:00:00Z",
            "--config",
            "archive.json",
            "--range",
            "manual-hash"
        ])
        .is_err()
    );
}
/// It held something at that moment, and the statement that it ran is known.
fn session(
    id: &str,
    evidence: culprit_protocol::DiagnosticEvidenceRef,
) -> culprit_protocol::derived_diagnosis::participants::DerivedParticipant {
    use culprit_model::{ActivityKey, NativeActivityIdentity, derived_diagnosis::DerivedParticipantRole as Role};
    use culprit_protocol::derived_diagnosis::participants::{
        DerivedActor, DerivedParticipant, DerivedParticipantStatement, DerivedStatement, DerivedWhen,
    };
    let session = NativeActivityIdentity { id: id.into(), generation: "native-owner-login-generation".into() };
    let actor = DerivedActor::Activity(ActivityKey { session, request: None, transaction: None });
    let sql = culprit_model::plan::DefinitionPayload::from_redacted_text("SELECT name FROM dbo.orders".into());
    let when = DerivedWhen::look("2020-01-01T12:00:00Z");
    let mut participant = DerivedParticipant::new(Some(actor), when, [Role::Holder]);
    participant.statements.push(DerivedParticipantStatement::Current { statement: DerivedStatement::new(sql) });
    participant.evidence.push(evidence);
    participant
}

pub(crate) fn incident_report() -> culprit_core::IncidentReadReport {
    use culprit_core::{DerivedIncident, IncidentReadReport, telemetry::*};
    use culprit_model::{
        derived_diagnosis::DerivedDisplayContext,
        plan::{ActivityClient, digest},
    };
    use culprit_protocol::derived_diagnosis::DerivedCase;
    use culprit_protocol::{
        IncidentDatabaseSelector, NativeRecordIdentity, TelemetryStream, batch_id,
        derived_diagnosis::participants::{DerivedHolding, DerivedStatementSupport},
        reports::incident_history_report::IncidentHistoryReport,
    };
    let samples: serde_json::Value =
        serde_json::from_str(include_str!("../../../../fixtures/incident-history.sample.json")).unwrap();
    let history: IncidentHistoryReport = serde_json::from_value(samples["ongoing"].clone()).unwrap();
    let mut entry = history.entries[0].clone();
    let mut original = entry.evidence.iter().find_map(|row| row.reference.clone()).unwrap();
    original.stream = TelemetryStream::OperationalSamples;
    original.batch_id = batch_id(&original.capture.observation_id, original.stream).unwrap();
    original.native_key =
        NativeRecordIdentity::Operational { source: DIAGNOSTICS_SOURCE.into(), key: entry.revision_id.clone() };
    entry.original = Some(original.clone());
    let mut messages: culprit_protocol::derived_diagnosis::messages::DerivedIncidentMessages = serde_json::from_str(
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/incident-history.sample.messages.json")),
    )
    .unwrap();
    messages.victim_summary = culprit_model::message!(
        "view.incident_history.revision",
        condition = "observed victim\n\u{1b}native label",
        revision = culprit_model::i18n::MessageValue::Digits(entry.revision.to_string()),
    );
    let mut holder = session("43", history.entries[0].evidence[0].reference.clone().unwrap());
    holder.client =
        Some(ActivityClient { application: Some("native-app".into()), user: None, host: Some("native-host".into()) });
    holder.client_library = Some("native-library".into());
    holder.client_process_id = Some("4294967296".into());
    let mut case = culprit_checks::case::Case::default();
    case.add(holder.holding(DerivedHolding::NotMeasured).supported(&DerivedStatementSupport::HeldScarceResource))
        .unwrap();
    let case = case.judge(culprit_checks::case::who::LOCK_HOLDER);
    let incident = DerivedIncident {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        analysis_id: digest(b"controlled formatter analysis"),
        database: Some(IncidentDatabaseSelector::from_key(&digest(b"controlled route")).unwrap()),
        display: DerivedDisplayContext { connection_alias: "alias".into(), environment: None, database_name: None },
        entry,
        original_interval: None,
        trouble: None,
        revision_reference: original,
        victim_summary: messages.victim_summary.render(),
        earlier: None,
        case: DerivedCase::new(case.verdict, Vec::new(), case.participants),
        developer_action: messages.developer_action.render(),
        verification: messages.verification.render(),
        messages,
    };
    IncidentReadReport {
        database: incident.database.clone().unwrap(),
        from: "2020-01-01T12:00:00Z".into(),
        until: "2020-01-01T12:10:00Z".into(),
        recorded_before: "2020-01-01T13:00:00Z".into(),
        discovery_complete: false,
        incidents: vec![incident],
        interpretations: vec![],
        analyses: vec![],
        history,
        relationships: vec![],
        gaps: vec![culprit_protocol::IncidentReadGap::CandidateLimit],
        archive_work: Default::default(),
        candidate_rows: 0,
    }
}
#[test]
fn human_incident_output_never_calls_a_candidate_responsible_and_escapes_database_text() {
    let report = incident_report();
    let text = native::incidents(&report);
    assert!(text.contains(&t!("view.case.status.candidates_only")));
    assert!(text.contains(&t!("view.case.statement.supported")));
    assert!(!text.contains(&t!("view.case.statement.responsible")));
    assert!(text.contains(&t!("evidence.cli.page_holders.sql", sql = "SELECT name FROM dbo.orders")));
    assert!(text.contains(&t!("incident.cli.mechanism_unknown")));
    assert!(text.contains(&t!("evidence.cli.read_incomplete")));
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("\\u{1b}"));
    let json = serde_json::to_value(&report).unwrap();
    let row = &json["incidents"][0];
    for key in ["engine", "victim_summary", "case", "developer_action", "verification"] {
        assert!(row.get(key).is_some(), "{key}");
    }
    assert_eq!(row["case"]["status"], "candidates-only");
    assert_eq!(row["case"]["participants"]["entries"][0]["client"]["application"], "native-app");
}

#[test]
fn an_incident_says_when_other_rules_analyzed_it() {
    let mut report = incident_report();
    let shown = &report.incidents[0];
    report.interpretations = vec![culprit_protocol::IncidentInterpretation {
        analysis_id: shown.analysis_id.clone(),
        revision_id: shown.entry.revision_id.clone(),
        rules_version: "rules-2".into(),
        by_current_rules: false,
        others: vec![],
        explanation: "Made by other rules\u{1b}.".into(),
    }];
    let text = native::incidents(&report);
    assert!(text.contains("\nMade by other rules\\u{1b}.\n"), "{text}");
    report.interpretations[0].analysis_id = "another".into();
    assert!(!native::incidents(&report).contains("Made by other rules"));
}

fn analysis_context(report: &culprit_core::IncidentReadReport) -> culprit_core::IncidentAnalysisContext {
    use culprit_core::*;
    use culprit_model::{
        check_evidence::CheckStatus,
        derived_diagnosis::{DerivedCheckEvaluation, DerivedContextIssue},
    };
    use culprit_protocol::derived_diagnosis::DerivedFindingEvaluations;
    let (_, mut diagnosis) = culprit_workspace::fixture_admission::recorded::derived_diagnosis_output();
    let description = &mut diagnosis.description;
    description.input_read_complete = false;
    description.context_issues =
        vec![DerivedContextIssue::MissingOriginal, DerivedContextIssue::AcquisitionCatalogOnly];
    description.finding_evaluations = DerivedFindingEvaluations {
        checks: vec![DerivedCheckEvaluation {
            check: "controlled-native-check".into(),
            status: CheckStatus::Unavailable,
            reason: None,
            missing: vec![],
            assessed_queries: 0,
            unlisted: 0,
        }],
        assessments: vec![],
        assessment_count: 1,
        omitted_assessments: 1,
    };
    description.analysis_id = description.expected_analysis_id().unwrap();
    assert!(description.is_valid());
    IncidentAnalysisContext {
        capture: report.incidents[0].revision_reference.capture_ref(),
        description: diagnosis.description,
    }
}

#[test]
fn human_incidents_preserve_context_and_evaluation_limitations_even_without_output_coverage_gaps() {
    let mut report = incident_report();
    report.analyses = vec![analysis_context(&report)];
    assert!(report.analyses[0].description.output_coverage.limitations().is_empty());
    let text = native::incidents(&report);
    for reason in report.analyses[0].description.limitations() {
        assert!(text.contains(&culprit_model::format::escaped_preview(&reason, 1024).text), "{reason}");
    }
    assert!(text.contains(&t!("incident.cli.inputs_partial")));
    let description = &mut report.analyses[0].description;
    description.input_read_complete = true;
    description.context_issues.clear();
    description.finding_evaluations = Default::default();
    description.analysis_id = description.expected_analysis_id().unwrap();
    assert!(description.is_valid());
    let complete = native::incidents(&report);
    assert!(!complete.contains(&t!("view.synthesis.context.limited_checks")));
    assert!(!complete.contains(&t!("incident.cli.inputs_partial")));
}

#[test]
fn human_incidents_show_who_took_part_with_its_client_in_the_readers_language() {
    let report = incident_report();
    let before = serde_json::to_value(&report).unwrap();
    culprit_model::i18n::scope("fr", || {
        let text = native::incidents(&report);
        assert!(text.contains(&t!("view.case.who.session", id = "43")));
        assert!(text.contains(&t!("view.case.role.holder")));
        for shown in ["native-app", "native-host", "native-library", "4294967296"] {
            assert!(text.contains(shown), "{shown}");
        }
        assert!(text.contains(&t!("incident.cli.caller_qualification")));
        assert!(!text.contains(&t!("incident.cli.caller_unavailable")));
        assert!(!text.contains("native-owner-login-generation"));
        for reference in report.incidents[0].case.participants.entries[0].receipts() {
            assert!(!text.contains(reference.manifest_sha256.as_str()));
            assert!(!text.contains(reference.payload_sha256.as_str()));
        }
    });
    assert_eq!(serde_json::to_value(&report).unwrap(), before, "formatting never rewrites the retained source/cache");
}

#[test]
fn an_incident_as_json_withholds_the_digests_of_its_rows() {
    let report = incident_report();
    let roster = culprit_portable_roster::builtin_roster();
    let written = bounded_output::warehouse_json(&report, bounded_output::DEFAULT_JSON_BYTES, &roster).unwrap();
    let written = String::from_utf8(written).unwrap();
    let originals = crate::test_support::disclosure_probe::OriginalDigests::default().withheld_in(&report);
    assert!(!originals.is_empty());
    assert_eq!(originals.shown_in(&written), None);
    let written: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(written["incidents"][0]["revision_reference"]["payload_sha256"], "withheld");
}

#[test]
fn an_incident_tells_nobody_which_hidden_value_a_definition_in_its_evidence_had() {
    use crate::test_support::hidden_value::{TWO_VALUES, assert_look_the_same, definition_with};
    let roster = culprit_portable_roster::builtin_roster();
    let [first, other] = TWO_VALUES.map(|value| {
        let mut report = incident_report();
        let evidence = &mut report.incidents[0].case.participants.entries[0].evidence;
        let definition = definition_with(value, &evidence[0]);
        // The row that opened an incident gives the incident its ID.
        let id = definition.key().unwrap();
        evidence.push(definition);
        report.incidents[0].entry.episode_id = id;
        let written = bounded_output::warehouse_json(&report, bounded_output::DEFAULT_JSON_BYTES, &roster).unwrap();
        [native::incidents(&report), String::from_utf8(written).unwrap()]
    });
    assert!(first[1].contains("object-definitions") && first[1].contains("episode_id"));
    assert_look_the_same("the incident as text", [&first[0], &other[0]]);
    assert_look_the_same("the incident as JSON", [&first[1], &other[1]]);
}

#[test]
fn human_client_fields_escape_controls_and_truncate_unicode_without_changing_unknowns() {
    let mut report = incident_report();
    let participant = &mut report.incidents[0].case.participants.entries[0];
    let application = format!("{}\n\u{1b}end-native-application", "界".repeat(120));
    let client = participant.client.as_mut().unwrap();
    client.application = Some(application.clone().into());
    client.host = Some("host\n\u{1b}label".into());
    participant.client_library = None;
    let text = native::incidents(&report);
    assert!(text.contains(&culprit_model::format::escaped_preview(&application, 100).text));
    assert!(text.contains("host\\n\\u{1b}label"));
    assert!(!text.contains('\u{1b}'));
    assert!(!text.contains("end-native-application"));
    assert!(text.contains(&t!(
        "incident.cli.caller_session",
        library = t!("evidence.cli.page_holders.not_recorded"),
        process = "4294967296"
    )));
    let participant = &mut report.incidents[0].case.participants.entries[0];
    (participant.client, participant.client_process_id) = (None, None);
    assert!(native::incidents(&report).contains(&t!("incident.cli.caller_unavailable")));
}
