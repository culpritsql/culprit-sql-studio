use super::{
    ChangeEvent, CollectionDescription, DIAGNOSTICS_SOURCE, DerivedCaller, DerivedChange, DerivedDiagnosis,
    DerivedIncident, DerivedIncidentQuery, DerivedQueryIdentity, ExportedRecord, IncidentHistoryEntry,
    SourceObservation, TelemetryCollection, TelemetryRecord,
};
use culprit_model::{
    ActivityKey, CaptureIdentity, CaptureRevision, NativeActivityIdentity,
    derived_diagnosis::{
        DerivedAttributionStatus, DerivedCatalogProvenance, DerivedCausalRole, DerivedCausalRoleKind,
        DerivedCheckEvaluation, DerivedContextIssue, DerivedDiagnosisCounts, DerivedDisplayContext, DerivedInputRole,
        DerivedOutputCoverage, DerivedOutputCoverageSet, DerivedOutputGap,
    },
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::{ActivityClient, DefinitionPayload, PayloadUnavailable, digest},
    time::{SourceContinuity, TelemetryInterval},
};
use culprit_model::{
    ComponentVersion, MeasurementScope,
    analysis_provenance::AnalysisOrigin,
    events::{EventKind, EventSource},
    identity::DatabaseIdentity,
};
use culprit_mssql::catalog::settings::SettingsCatalog;
use culprit_postgres_knowledge::timescale::jobs::evidence::TIMESCALE_JOB_RUNS_SOURCE;
use culprit_protocol::derived_diagnosis::messages::DerivedIncidentMessages;
use culprit_protocol::{
    ActivityWaitOwner, DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle,
    IncidentDatabaseSelector, NativeRecordIdentity, REPRESENTATION_VERSION, SourcePartition, TelemetryStream, batch_id,
    collector_fleet::DiagnosticAnalysisIssue,
    derived_diagnosis::{
        DERIVED_DIAGNOSIS_SOURCE, DerivedChangeEvaluation, DerivedDiagnosisDescription, DerivedFindingAssessment,
        DerivedFindingEvaluations, DerivedFindingScope, DerivedInputReference,
    },
};

mod incident_wording;
mod locks;
mod participants;

fn capture(id: &str) -> DiagnosticCaptureRef {
    DiagnosticCaptureRef {
        capture: CaptureIdentity {
            observation_id: id.into(),
            revision: Some(CaptureRevision {
                outbox_id: "controlled-owner".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        },
        manifest_sha256: digest(id.as_bytes()),
        source_scope_id: digest(b"controlled-scope"),
    }
}
fn reference(id: &str) -> DiagnosticEvidenceRef {
    let capture = capture(id);
    DiagnosticEvidenceRef {
        capture: capture.capture.clone(),
        manifest_sha256: capture.manifest_sha256,
        source_scope_id: capture.source_scope_id,
        stream: TelemetryStream::OperationalSamples,
        native_key: NativeRecordIdentity::Operational { source: DIAGNOSTICS_SOURCE.into(), key: digest(b"revision") },
        batch_id: batch_id(id, TelemetryStream::OperationalSamples).unwrap(),
        record_id: digest(b"record"),
        payload_sha256: digest(b"payload"),
        representation_version: REPRESENTATION_VERSION,
        row_ordinal: 0,
    }
}
pub(crate) fn description() -> DerivedDiagnosisDescription {
    let mut description = DerivedDiagnosisDescription {
        analysis_id: String::new(),
        analyzer: ComponentVersion {
            component: "controlled-analyzer".into(),
            version: Some("1".into()),
            revision: None,
        },
        rules_version: "rules-1".into(),
        language: "en".into(),
        display: display(),
        recorded_at: "2026-11-21T11:00:00Z".into(),
        observed_from: "2026-11-21T10:00:00Z".into(),
        observed_until: "2026-11-21T10:01:00Z".into(),
        inputs: vec![DerivedInputReference {
            capture: capture("original"),
            role: DerivedInputRole::Revision,
            catalog: None,
        }],
        origin: AnalysisOrigin::Collected,
        finding_evaluations: Default::default(),
        change_evaluations: vec![],
        context_issues: vec![],
        input_read_complete: true,
        counts: DerivedDiagnosisCounts::default(),
        output_coverage: DerivedOutputCoverageSet {
            incidents: DerivedOutputCoverage::Evaluated,
            findings: DerivedOutputCoverage::Evaluated,
            changes: DerivedOutputCoverage::Evaluated,
        },
    };
    description.analysis_id = description.expected_analysis_id().unwrap();
    description
}
fn display() -> DerivedDisplayContext {
    DerivedDisplayContext {
        connection_alias: "Production alias".into(),
        environment: Some("prod".into()),
        database_name: None,
    }
}
fn database() -> DatabaseIdentity {
    DatabaseIdentity::server(culprit_portable_roster::engine_ids::MSSQL, "app", "fixture.invalid", 1433, None)
}
pub(crate) fn incident() -> DerivedIncident {
    use culprit_model::i18n::MessageValue;
    let reference = reference("original");
    let entry = IncidentHistoryEntry {
        controller_version: 1,
        revision_id: digest(b"revision"),
        episode_id: digest(b"episode"),
        target_id: database().telemetry_id().unwrap(),
        target_scope: MeasurementScope::Database,
        scope_id: digest(b"scope"),
        source: "activity".into(),
        scope: MeasurementScope::Database,
        scope_label: culprit_model::message!(
            "view.incident_history.native_scope",
            scope = MessageValue::keyword("database")
        )
        .into(),
        revision: "2".parse().unwrap(),
        previous_revision: Some(culprit_protocol::EpisodeRevision::FIRST),
        predecessor_selected: false,
        lifecycle: DiagnosticLifecycle::Active,
        analysis: DiagnosticAnalysisStatus::Partial,
        title: culprit_model::message!(
            "view.incident_history.revision",
            condition =
                culprit_model::message!("view.incident_history.condition", kind = MessageValue::keyword("blocked")),
            revision = MessageValue::Digits("2".into())
        )
        .into(),
        phase: culprit_model::message!(
            "view.incident_history.phase",
            lifecycle = MessageValue::keyword("active"),
            analysis = MessageValue::keyword("partial")
        )
        .into(),
        first_seen_at: culprit_model::UtcInstant::parse("2026-11-21T10:00:00Z").unwrap(),
        last_seen_at: culprit_model::UtcInstant::parse("2026-11-21T10:01:00Z").unwrap(),
        recorded_at: culprit_model::UtcInstant::parse("2026-11-21T10:02:00Z").unwrap(),
        original: None,
        evidence: vec![],
        input_references: 1,
        followup_recipe: None,
        followup_recipe_version: None,
        issue: Some(DiagnosticAnalysisIssue::EvidenceUnavailable),
        reasons: vec![],
        next_step: culprit_model::message!("view.incident_history.next.incomplete").into(),
    };
    let messages =
        DerivedIncidentMessages::for_entry(&entry, None, None, None, culprit_model::message!("view.synthesis.verify"));
    DerivedIncident {
        analysis_id: description().analysis_id,
        database: Some(IncidentDatabaseSelector::from_route(&database()).unwrap()),
        display: display(),
        entry,
        original_interval: None,
        revision_reference: reference,
        victim_summary: messages.victim_summary.render(),
        affected_queries: vec![],
        culprit_queries: vec![],
        candidate_queries: vec![],
        participants: Default::default(),
        attribution_status: DerivedAttributionStatus::Unestablished,
        mechanism: None,
        developer_action: messages.developer_action.render(),
        verification: messages.verification.render(),
        caller: None,
        messages,
    }
}
#[test]
fn route_selector_removes_only_incarnation_and_never_normalizes_names_or_endpoints() {
    let mut route = database();
    let key = IncidentDatabaseSelector::from_route(&route).unwrap();
    route.incarnation = Some("another-incarnation".into());
    assert_eq!(IncidentDatabaseSelector::from_route(&route).unwrap(), key);
    route.database = "APP".into();
    assert_ne!(IncidentDatabaseSelector::from_route(&route).unwrap(), key);
    assert!(serde_json::from_str::<IncidentDatabaseSelector>(&format!("\"{}\"", "A".repeat(64))).is_err());
    assert_eq!(serde_json::from_value::<IncidentDatabaseSelector>(serde_json::to_value(&key).unwrap()).unwrap(), key);
}
#[test]
fn empty_capture_and_partial_selected_inputs_are_valid_without_a_dummy_row_or_healthy_claim() {
    let mut output =
        DerivedDiagnosis { description: description(), incidents: vec![], findings: vec![], changes: vec![] };
    assert!(output.validate().is_ok());
    assert_eq!(output.clone().into_records::<TelemetryRecord>().count(), 0);
    output.description.input_read_complete = false;
    assert!(output.validate().is_ok());
    assert!(!output.description.input_read_complete);
    output.description.counts.incidents = 1;
    assert!(output.validate().is_err());
}
#[test]
fn saved_diagnosis_counts_and_row_keys_cover_the_exact_published_families() {
    let mut output = DerivedDiagnosis::empty(description());
    output.incidents.push(incident());
    assert!(output.validate().is_err());
    output.description.counts = output.counts().unwrap();
    output.validate().unwrap();
    assert_eq!(output.referenced_evidence().collect::<Vec<_>>(), vec![&output.incidents[0].revision_reference]);
    let restored: DerivedDiagnosis = serde_json::from_slice(&serde_json::to_vec(&output).unwrap()).unwrap();
    assert_eq!(restored, output);
    let records = restored.into_records::<TelemetryRecord>().collect::<Vec<_>>();
    assert!(matches!(records.as_slice(), [TelemetryRecord::DerivedIncident(row)] if **row == output.incidents[0]));
    output.incidents.push(incident());
    output.description.counts = output.counts().unwrap();
    assert!(output.validate().is_err(), "matching counts cannot authorize a repeated incident key");
}

#[test]
fn capture_membership_does_not_claim_row_authentication_and_exact_manifest_change_is_rejected() {
    let header = description();
    let mut row = reference("original");
    assert!(header.contains_capture_for(&row));
    row.row_ordinal = 99;
    assert!(
        header.contains_capture_for(&row),
        "the input resolver, not header membership, authenticates row positions"
    );
    row.manifest_sha256 = digest(b"tampered original");
    assert!(!header.contains_capture_for(&row));
    let mut header = header;
    header.inputs.push(header.inputs[0].clone());
    header.analysis_id = header.expected_analysis_id().unwrap();
    assert!(!header.is_valid());
    header.inputs[1].capture.manifest_sha256 = digest(b"contradictory capture manifest");
    header.analysis_id = header.expected_analysis_id().unwrap();
    assert!(!header.is_valid(), "one original capture cannot claim two manifest bodies");
}
#[test]
fn recorded_limitation_messages_are_bound_to_their_own_reason() {
    let mut row = incident();
    let message = culprit_model::message!("view.transaction_metadata.continuation.unavailable");
    let reason = culprit_model::message!("view.incident_history.limit.predecessor");
    row.entry.reasons = vec![reason.clone().into(), message.clone().into()];
    row.messages.reasons = vec![reason.clone(), message.clone()];
    assert!(row.is_valid());
    row.messages.reasons.swap(0, 1);
    assert!(!row.is_valid(), "a message cannot claim a different reason");
    row.messages.reasons = vec![reason, message.clone(), message];
    assert!(!row.is_valid(), "a dangling message must not be accepted");
}

#[test]
fn utc_description_and_original_interval_are_independent_of_native_offset_free_labels() {
    let mut row = incident();
    assert!(row.is_valid());
    row.original_interval = Some(TelemetryInterval {
        native_id: "native-1".into(),
        from: "2026-11-21T10:00:00".into(),
        until: "2026-11-21T10:01:00".into(),
    });
    assert!(!row.is_valid());
    row.original_interval.as_mut().unwrap().from.push('Z');
    row.original_interval.as_mut().unwrap().until.push('Z');
    assert!(row.is_valid());
    let mut header = description();
    header.observed_from = "2026-11-21T10:00:00".into();
    assert!(!header.is_valid());
    header = description();
    header.recorded_at = "2026-11-21T13:00:00+02:00".into();
    assert!(!header.is_valid());
}
#[test]
fn an_incident_must_preserve_an_ordered_observation_window_at_native_precision() {
    let original = incident();
    assert!(original.is_valid());
    let accepts = |first: &str, last: &str| {
        let mut wire = serde_json::to_value(&original).unwrap();
        wire["entry"]["first_seen_at"] = serde_json::json!(first);
        wire["entry"]["last_seen_at"] = serde_json::json!(last);
        serde_json::from_value::<DerivedIncident>(wire).is_ok_and(|row| row.is_valid())
    };
    let earlier = "2026-11-21T10:00:00.000000001Z";
    let later = "2026-11-21T10:00:00.000000002Z";
    assert!(accepts(earlier, earlier));
    assert!(accepts(earlier, later));
    assert!(accepts("2026-11-21T12:00:00.000000001+02:00", later));
    assert!(!accepts(later, earlier));
    assert!(!accepts("2026-11-21T10:00:00", later));
    assert!(!accepts(earlier, "unrecorded-native-clock"));
}

#[test]
fn decimal_predecessor_lifecycle_and_enrichment_survive_without_a_false_culprit() {
    let mut row = incident();
    assert!(row.is_valid());
    assert_eq!(row.entry.previous_revision, Some(culprit_protocol::EpisodeRevision::FIRST));
    for malformed in ["0".to_owned(), digest(b"not a revision number")] {
        let mut wire = serde_json::to_value(&row).unwrap();
        wire["entry"]["previous_revision"] = serde_json::json!(malformed);
        assert!(serde_json::from_value::<DerivedIncident>(wire).is_err());
    }
    row.entry.previous_revision = Some(row.entry.revision);
    assert!(!row.is_valid());
    row = incident();
    row.attribution_status = DerivedAttributionStatus::ActorOnly;
    assert!(!row.is_valid());
    row = incident();
    row.entry.lifecycle = DiagnosticLifecycle::Resolved;
    assert!(row.is_valid());
    assert_eq!(row.entry.analysis, DiagnosticAnalysisStatus::Partial);
    assert!(row.culprit_queries.is_empty());
}
#[test]
fn version_exact_inputs_and_approved_labels_choose_analysis_identity_without_becoming_native_identity() {
    let header = description();
    let id = header.analysis_id.clone();
    let mut changed = header.clone();
    changed.rules_version = "rules-2".into();
    assert_ne!(changed.expected_analysis_id().unwrap(), id);
    changed = header.clone();
    changed.inputs[0].capture.manifest_sha256 = digest(b"new native original");
    assert_ne!(changed.expected_analysis_id().unwrap(), id);
    changed = header.clone();
    changed.display.connection_alias = "Another alias".into();
    assert_ne!(changed.expected_analysis_id().unwrap(), id);
    assert!(!changed.is_valid(), "a label change requires a newly bound analysis identity");
    let mut row = incident();
    let original_database = row.database.clone();
    row.display.connection_alias = "Another alias".into();
    assert_eq!(row.analysis_id, id);
    assert!(!row.fits_description(&header), "row labels must come from their authenticated analysis header");
    changed.analysis_id = changed.expected_analysis_id().unwrap();
    row.analysis_id = changed.analysis_id.clone();
    assert!(row.fits_description(&changed));
    assert_eq!(row.database, original_database, "display aliases do not grant native ownership");
}

#[test]
fn empty_evaluation_keeps_approved_labels_and_unknown_names_after_serialization() {
    let output = DerivedDiagnosis { description: description(), incidents: vec![], findings: vec![], changes: vec![] };
    output.validate().unwrap();
    let restored: DerivedDiagnosis = serde_json::from_slice(&serde_json::to_vec(&output).unwrap()).unwrap();
    assert_eq!(restored.description.display, display());
    assert_eq!(restored.description.display.database_name, None);
    assert_eq!(restored.description.counts.total(), Some(0));
    assert_eq!(
        restored.into_records::<TelemetryRecord>().count(),
        0,
        "an identifiable empty result needs no invented row"
    );
}
#[test]
fn local_output_is_not_a_native_recipe_and_unknown_target_never_becomes_current_authority() {
    let roster = culprit_portable_roster::builtin_roster();
    assert!(TelemetryCollection::DerivedDiagnosis.is_local_output());
    assert!(TelemetryCollection::Diagnostics.is_local_output());
    assert!(!TelemetryCollection::Activity.is_local_output());
    let mut row = incident();
    let source = CollectionDescription {
        target: database().into(),
        partition: SourcePartition::Target,
        source: DERIVED_DIAGNOSIS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::DerivedDiagnosis(Box::new(description())),
    };
    let mut header = description();
    header.counts.incidents = 1;
    let mut source = source;
    source.observation = SourceObservation::DerivedDiagnosis(Box::new(header));
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture("derived").capture,
            TelemetryRecord::DerivedIncident(Box::new(row.clone())),
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .is_ok()
    );
    let mut wrong_analysis = row.clone();
    wrong_analysis.analysis_id = digest(b"foreign analysis");
    let mut wrong_id = row.clone();
    wrong_id.entry.target_id = digest(b"foreign target");
    let mut wrong_scope = row.clone();
    wrong_scope.entry.target_scope = MeasurementScope::Server;
    row.database = Some(
        IncidentDatabaseSelector::from_route(&DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "foreign",
            "fixture.invalid",
            1433,
            None,
        ))
        .unwrap(),
    );
    let mut names = std::collections::BTreeSet::new();
    for (row, expected) in [
        (wrong_analysis, "telemetry.export.derived_incident_matches_description"),
        (wrong_id, "telemetry.export.derived_incident_target_id_matches"),
        (wrong_scope, "telemetry.export.derived_incident_target_scope_matches"),
        (row, "telemetry.export.derived_incident_database_matches"),
    ] {
        let error = ExportedRecord::new_in(
            &source,
            &capture("derived").capture,
            TelemetryRecord::DerivedIncident(Box::new(row)),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
        .err()
        .unwrap();
        let rule = error.diagnostic().unwrap().locator().unwrap();
        assert_eq!(rule, expected);
        assert!(names.insert(rule.to_owned()), "{rule}");
    }
}
#[test]
fn change_export_redacts_direct_words_without_changing_original_event_identity_or_time() {
    let mut change = DerivedChange {
        analysis_id: description().analysis_id,
        database: Some(IncidentDatabaseSelector::from_route(&database()).unwrap()),
        display: display(),
        change: ChangeEvent::new(
            EventKind::Mark,
            EventSource::Mark,
            "deploy",
            "2026-11-21T10:00:00Z",
            "Executed SELECT 'private-change-canary'",
        ),
        inputs: vec![reference("original")],
    };
    change.change.mark_id = Some("private-mark".into());
    let id = change.change.id.clone();
    let at = change.change.at.clone();
    let redaction_roster =
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    change.redact_for_grammar(redaction_roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar());
    assert_eq!(change.change.mark_id, None);
    assert!(!change.change.title.text().contains("private-change-canary"));
    assert_eq!(change.change.id, id);
    assert_eq!(change.change.at, at);
}

#[test]
fn unevaluated_zero_changes_and_capture_wide_finding_basis_remain_explicit() {
    let mut header = description();
    header.output_coverage.changes =
        DerivedOutputCoverage::ContextUnavailable { reason: DerivedOutputGap::CatalogComparisonUnavailable };
    assert!(header.is_valid());
    assert_eq!(header.output_coverage.limitations().len(), 1);
    header.counts.changes = 1;
    assert!(!header.is_valid(), "an unavailable comparison cannot emit or grade a change");
    let value = serde_json::to_value(header.output_coverage).unwrap();
    assert_eq!(value["changes"]["state"], "context-unavailable");
    assert_eq!(value["changes"]["reason"], "catalog-comparison-unavailable");
    let original = reference("original");
    let mut change = DerivedChange {
        analysis_id: description().analysis_id,
        database: Some(IncidentDatabaseSelector::from_route(&database()).unwrap()),
        display: display(),
        change: ChangeEvent::new(
            EventKind::Mark,
            EventSource::Mark,
            "mark",
            "2026-11-21T10:00:00Z",
            "Deployment marked",
        ),
        inputs: vec![],
    };
    assert!(change.fits_description(&description()));
    change.inputs = vec![original.clone(), original];
    assert!(!change.is_valid());
    let query = DerivedIncidentQuery {
        causal_role: None,
        identity: None,
        sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        caller: None,
        evidence: vec![],
    };
    assert!(!query.is_valid(), "actual query/cause evidence never becomes a capture-wide placeholder");
}

#[test]
fn zero_findings_keep_typed_locked_evaluations_and_independent_context_gaps() {
    use culprit_model::{check_evidence::CheckStatus, derived_diagnosis::CollectedQueryPopulation};
    let mut header = description();
    header.finding_evaluations = DerivedFindingEvaluations {
        checks: vec![DerivedCheckEvaluation {
            check: "unused-index".into(),
            status: CheckStatus::Unavailable,
            reason: None,
            missing: vec![culprit_model::Capability::IndexUsage],
            assessed_queries: 0,
            unlisted: 0,
        }],
        assessments: vec![DerivedFindingAssessment {
            input: 0,
            scope: DerivedFindingScope::QueryHistory { population: CollectedQueryPopulation::Unknown },
            checks: vec![0],
            limitations: vec![culprit_model::derived_diagnosis::CollectedAnalysisLimit::MissingSchema],
            catalog_inputs: vec![],
        }],
        assessment_count: 1,
        omitted_assessments: 0,
    };
    header.context_issues.push(DerivedContextIssue::MissingOriginal);
    header.analysis_id = header.expected_analysis_id().unwrap();
    assert!(header.is_valid());
    assert!(header.input_read_complete, "available selected bodies reached EOF independently of missing context");
    assert_eq!(header.counts.findings, 0);
    assert_eq!(header.limitations().len(), 2);
    let restored: DerivedDiagnosisDescription = serde_json::from_slice(&serde_json::to_vec(&header).unwrap()).unwrap();
    assert_eq!(restored, header);
    header.finding_evaluations.assessments[0].checks[0] = 1;
    assert!(!header.is_valid(), "an invalid check-state reference cannot become an assessed empty result");
}
#[test]
fn omitted_evaluation_detail_is_explicit_and_unknown_indices_or_totals_refuse() {
    let mut header = description();
    header.finding_evaluations.assessment_count = 100;
    header.finding_evaluations.omitted_assessments = 100;
    assert!(header.is_valid());
    assert_eq!(header.limitations().len(), 1);
    header.finding_evaluations.omitted_assessments = 99;
    assert!(!header.is_valid());
    header.finding_evaluations.omitted_assessments = 100;
    header.context_issues = vec![DerivedContextIssue::PartialCatalog, DerivedContextIssue::PartialCatalog];
    assert!(!header.is_valid(), "repeated reasons are not independent evidence gaps");
}

#[test]
fn missing_context_selection_changes_analysis_identity_without_turning_a_retry_into_enrichment() {
    let before = description();
    let mut gap = before.clone();
    gap.context_issues = vec![DerivedContextIssue::MissingOriginal];
    assert_ne!(gap.expected_analysis_id().unwrap(), before.analysis_id);
    assert!(!gap.is_valid(), "the previous selected-context identity must not authenticate different context gaps");
    gap.analysis_id = gap.expected_analysis_id().unwrap();
    assert!(gap.is_valid());
    gap.finding_evaluations.assessment_count = 1;
    gap.finding_evaluations.omitted_assessments = 1;
    assert_eq!(gap.expected_analysis_id().unwrap(), gap.analysis_id, "rendered evaluation is rules-and-input output");
}

#[test]
fn saved_incident_queries_reject_conflicting_receipts_even_when_each_is_valid_alone() {
    let first = reference("original");
    let mut query = DerivedIncidentQuery {
        causal_role: None,
        identity: None,
        sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        caller: None,
        evidence: vec![first.clone(), reference("later")],
    };
    assert!(query.is_valid(), "a record may recur across distinct captures");

    let mut changed_body = first.clone();
    changed_body.payload_sha256 = digest(b"changed payload");
    let mut moved_row = first.clone();
    moved_row.row_ordinal = 1;
    let mut conflicting_capture = moved_row.clone();
    conflicting_capture.record_id = digest(b"another record");
    conflicting_capture.manifest_sha256 = digest(b"another manifest");
    for reference in [changed_body, moved_row, conflicting_capture] {
        assert!(reference.is_valid());
        query.evidence[1] = reference;
        assert!(!query.is_valid(), "a single native claim cannot have two histories");
    }
}

#[test]
fn retained_candidate_queries_require_the_same_attribution_as_the_projection() {
    let mut row = incident();
    assert!(row.is_valid());
    row.candidate_queries.push(DerivedIncidentQuery {
        causal_role: None,
        identity: None,
        sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        caller: None,
        evidence: vec![reference("original")],
    });
    row.attribution_status = DerivedAttributionStatus::CandidatesOnly;
    assert!(row.is_valid());
    row.attribution_status = DerivedAttributionStatus::Unestablished;
    assert!(!row.is_valid(), "a saved status must not hide a retained candidate");
}

#[test]
fn established_actor_roles_require_their_typed_native_identity_and_never_promote_observed_sql() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let owner = ActivityWaitOwner::Session { id: "43".into(), generation: Some("native-owner-generation".into()) };
    let culprit = DerivedIncidentQuery {
        causal_role: Some(DerivedCausalRole::new(DerivedCausalRoleKind::NativeBlockingOwner)),
        identity: Some(DerivedQueryIdentity::NativeWaitOwner(owner)),
        sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        caller: None,
        evidence: vec![reference("original")],
    };
    assert!(culprit.is_valid());
    let mut row = incident();
    row.attribution_status = DerivedAttributionStatus::ActorOnly;
    row.culprit_queries = vec![culprit.clone()];
    assert!(row.is_valid());
    let encoded = serde_json::to_value(&row).unwrap();
    assert_eq!(encoded["culprit_queries"][0]["causal_role"]["kind"], "native-blocking-owner");
    let decoded: DerivedIncident = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded, row);
    row.culprit_queries[0].sql = culprit_model::plan::DefinitionPayload::sql_with_grammar(
        "SELECT 'observed-current-only'",
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
    );
    assert!(!row.is_valid(), "a native blocking actor does not prove the statement that acquired the lock");
    row.culprit_queries = vec![culprit.clone()];
    row.affected_queries = vec![culprit];
    assert!(!row.is_valid(), "the typed culprit role cannot be copied into the affected-query list");
}
#[test]
fn unknown_owner_and_missing_role_shape_never_authenticate_an_established_query_cause() {
    let mut query = DerivedIncidentQuery {
        causal_role: Some(DerivedCausalRole::new(DerivedCausalRoleKind::NativeBlockingOwner)),
        identity: Some(DerivedQueryIdentity::NativeWaitOwner(ActivityWaitOwner::Session {
            id: "43".into(),
            generation: None,
        })),
        sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        caller: None,
        evidence: vec![reference("original")],
    };
    assert!(!query.is_valid());
    query.causal_role = None;
    assert!(query.is_valid(), "unqualified actor identity remains unknown context without a causal role");
    let mut old_shape = serde_json::to_value(query).unwrap();
    old_shape.as_object_mut().unwrap().remove("causal_role");
    assert!(
        serde_json::from_value::<DerivedIncidentQuery>(old_shape).is_err(),
        "the new required-nullable field has no older-shape decoder"
    );
}

fn settings_description() -> DerivedDiagnosisDescription {
    let mut header = description();
    header.inputs = ["settings-before", "settings-after"]
        .into_iter()
        .enumerate()
        .map(|(index, id)| DerivedInputReference {
            capture: capture(id),
            role: DerivedInputRole::Catalog,
            catalog: Some(DerivedCatalogProvenance {
                observed_from: format!("2026-11-21T0{}:00:00Z", index + 8),
                observed_until: format!("2026-11-21T0{}:00:01Z", index + 8),
                native_time: None,
            }),
        })
        .collect();
    header.change_evaluations.push(DerivedChangeEvaluation::Settings {
        previous_input: 0,
        current_input: 1,
        observed_after: "2026-11-21T08:00:00Z".into(),
        observed_until: "2026-11-21T09:00:01Z".into(),
    });
    header.analysis_id = header.expected_analysis_id().unwrap();
    header
}

#[test]
fn zero_setting_changes_keep_exact_comparison_scope_and_plan_identity_without_a_schema_absence_claim() {
    let header = settings_description();
    let mut before = header.clone();
    before.change_evaluations.clear();
    assert_ne!(header.analysis_id, before.expected_analysis_id().unwrap());
    assert!(header.is_valid());
    assert_eq!(header.counts.changes, 0);
    assert!(header.limitations().iter().any(|reason| reason.contains("configuration values")));
    assert!(serde_json::to_vec(&header).unwrap().len() < 4 * 1024);
    for case in ["same-input", "wrong-role", "missing-input", "local-clock", "unavailable"] {
        let mut invalid = header.clone();
        let DerivedChangeEvaluation::Settings { current_input, observed_after, .. } =
            &mut invalid.change_evaluations[0]
        else {
            panic!()
        };
        match case {
            "same-input" => *current_input = 0,
            "wrong-role" => invalid.inputs[0].role = DerivedInputRole::Observation,
            "missing-input" => *current_input = 2,
            "local-clock" => *observed_after = "2026-11-21T08:00:00".into(),
            "unavailable" => {
                invalid.output_coverage.changes =
                    DerivedOutputCoverage::ContextUnavailable { reason: DerivedOutputGap::CatalogComparisonUnavailable }
            }
            _ => unreachable!(),
        }
        invalid.analysis_id = invalid.expected_analysis_id().unwrap();
        assert!(!invalid.is_valid(), "{case}");
    }
}
#[test]
fn rekeying_a_settings_evaluation_cannot_replace_the_original_acquisition_clocks() {
    let mut header = settings_description();
    // Equivalent spellings are the same instant, including the canonical nanosecond form.
    header.inputs[0].catalog.as_mut().unwrap().observed_from = "2026-11-21T08:00:00.000000000Z".into();
    header.analysis_id = header.expected_analysis_id().unwrap();
    assert!(header.is_valid());
    for case in ["start", "end", "overlap", "reversed"] {
        let mut changed = header.clone();
        let DerivedChangeEvaluation::Settings { observed_after, observed_until, .. } =
            &mut changed.change_evaluations[0]
        else {
            panic!()
        };
        match case {
            "start" => *observed_after = "2026-11-21T08:00:00.000000001Z".into(),
            "end" => *observed_until = "2026-11-21T09:00:01.000000001Z".into(),
            "overlap" => {
                changed.inputs[0].catalog.as_mut().unwrap().observed_until = "2026-11-21T09:00:00.000000001Z".into()
            }
            "reversed" => changed.inputs.swap(0, 1),
            _ => unreachable!(),
        }
        changed.analysis_id = changed.expected_analysis_id().unwrap();
        assert!(!changed.is_valid(), "{case}");
    }
}

fn setting_receipts(owner: SettingsCatalog, name: &str) -> [DiagnosticEvidenceRef; 2] {
    ["settings-before", "settings-after"].map(|id| {
        let mut row = reference(id);
        row.stream = TelemetryStream::SettingObservations;
        row.batch_id = batch_id(id, row.stream).unwrap();
        row.native_key = NativeRecordIdentity::Setting {
            source: owner.source().into(),
            namespace: owner.namespace().into(),
            name: name.into(),
        };
        row
    })
}

#[test]
fn a_named_settings_event_keeps_both_ordered_native_receipts_and_the_recorded_change_bounds() {
    let header = settings_description();
    let receipts = setting_receipts(SettingsCatalog::Scoped, "MAXDOP");
    let mut change = ChangeEvent::new(
        EventKind::Setting,
        EventSource::Scans,
        "MAXDOP",
        "2026-11-21T09:00:01Z",
        culprit_model::message!("engine.history.setting_changed", name = "MAXDOP", from = "0", to = "8"),
    )
    .action(culprit_model::events::EventAction::Changed)
    .object("MAXDOP");
    change.after = Some("2026-11-21T08:00:00Z".into());
    let row = DerivedChange {
        analysis_id: header.analysis_id.clone(),
        database: Some(IncidentDatabaseSelector::from_route(&database()).unwrap()),
        display: header.display.clone(),
        change,
        inputs: receipts.into(),
    };
    assert!(row.fits_description(&header));
    for case in [
        "reversed",
        "unpaired",
        "omitted",
        "different-name",
        "foreign-clock",
        "renamed",
        "folded",
        "foreign-event",
        "different-action",
    ] {
        let mut changed = row.clone();
        match case {
            "reversed" => changed.inputs.swap(0, 1),
            "unpaired" => changed.inputs.truncate(1),
            "omitted" => changed.inputs.clear(),
            "different-name" => {
                let NativeRecordIdentity::Setting { name, .. } = &mut changed.inputs[1].native_key else { panic!() };
                *name = "another-setting".into();
            }
            "foreign-clock" => changed.change.at = "2026-11-21T09:00:01.000000001Z".into(),
            "renamed" => changed.change.object = Some("unrelated".into()),
            "folded" => {
                changed.change.object = None;
                changed.inputs.clear();
            }
            "foreign-event" => changed.change.id = "unrelated-setting".into(),
            "different-action" => changed.change.action = Some(culprit_model::events::EventAction::Dropped),
            _ => unreachable!(),
        }
        assert!(!changed.fits_description(&header), "{case}");
    }
}

#[test]
fn qualified_setting_events_keep_their_raw_query_store_receipts() {
    let owner = SettingsCatalog::QueryStore;
    let name = "interval_length_minutes";
    let before = owner.application(name, Some("30"), None, None).unwrap();
    let after = owner.application(name, Some("60"), None, None).unwrap();
    let mut changes = culprit_checks::views::history_diff::setting_changes(
        [&before],
        [&after],
        ("2026-11-21T08:00:00Z", "2026-11-21T09:00:01Z"),
        &[],
    );
    let header = settings_description();
    let row = DerivedChange {
        analysis_id: header.analysis_id.clone(),
        database: Some(IncidentDatabaseSelector::from_route(&database()).unwrap()),
        display: header.display.clone(),
        change: changes.pop().unwrap(),
        inputs: setting_receipts(owner, name).into(),
    };
    assert_eq!(row.change.object.as_deref(), Some("query_store_options.interval_length_minutes"));
    assert!(row.fits_description(&header));
}

#[test]
fn a_folded_settings_change_remains_a_capture_level_event() {
    let header = settings_description();
    let row = DerivedChange {
        analysis_id: header.analysis_id.clone(),
        database: Some(IncidentDatabaseSelector::from_route(&database()).unwrap()),
        display: header.display.clone(),
        change: ChangeEvent::new(
            EventKind::Setting,
            EventSource::Scans,
            "many",
            "2026-11-21T09:00:01Z",
            culprit_model::message!("engine.history.settings_changed", n = 120, count = "120"),
        )
        .action(culprit_model::events::EventAction::Changed)
        .between("2026-11-21T08:00:00Z"),
        inputs: Vec::new(),
    };
    assert!(row.fits_description(&header));
}

#[test]
fn replication_growth_requires_distinct_instants_even_with_different_fractional_precision() {
    let mut inputs = settings_description().inputs;
    for input in &mut inputs {
        input.role = DerivedInputRole::Observation;
        input.catalog = None;
    }
    let comparison = |until: &str| DerivedChangeEvaluation::Replication {
        previous_input: 0,
        current_input: 1,
        observed_after: "2026-11-21T08:00:00Z".into(),
        observed_until: until.into(),
    };
    assert!(comparison("2026-11-21T08:00:00.000000001Z").is_valid_for(&inputs));
    assert!(!comparison("2026-11-21T08:00:00.000000000Z").is_valid_for(&inputs));
}

#[test]
fn derived_change_redaction_preserves_saved_catalog_authority_and_raw_detail_while_locales_are_explicit() {
    let mut row = DerivedChange {
        analysis_id: description().analysis_id,
        database: None,
        display: display(),
        inputs: vec![],
        change: ChangeEvent::new(
            EventKind::Setting,
            EventSource::Scans,
            "MAXDOP",
            "2026-11-21T10:00:00Z",
            culprit_model::message!(
                "engine.history.setting_changed",
                name = "MAXDOP",
                from = "N'private-event-canary'",
                to = "8"
            ),
        )
        .detail("native SELECT N'private-detail-canary'")
        .between("2026-11-21T09:00:00Z"),
    };
    let redaction_roster =
        culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    row.redact_for_grammar(redaction_roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar());
    let encoded = serde_json::to_vec(&row).unwrap();
    assert!(!String::from_utf8(encoded.clone()).unwrap().contains("private-event-canary"));
    assert!(!String::from_utf8(encoded.clone()).unwrap().contains("private-detail-canary"));
    assert!(row.change.title.source().is_some());
    assert!(row.change.detail.as_ref().unwrap().source().is_none());
    let mut restored: DerivedChange = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(restored, row, "deserialization preserves saved bytes and English");
    let english = restored.change.title.text().to_owned();
    culprit_model::i18n::scope("fr", || restored.change.refresh_language());
    assert_ne!(restored.change.title.text(), english);
    assert_eq!(restored.change.detail, row.change.detail);
    restored.change.clear_rendered_text();
    row.change.clear_rendered_text();
    assert_eq!(restored, row, "explicit locale rendering changes no event identity, source, clock or redacted input");
}

#[test]
fn zero_job_events_keep_the_single_original_assessment_and_cannot_impersonate_a_settings_pair() {
    let mut header = description();
    header.inputs[0].role = DerivedInputRole::Observation;
    let assessment = culprit_model::reports::jobs::JobExecutionAssessment {
        read_complete: true,
        sources: vec![culprit_model::reports::jobs::JobExecutionSourceCoverage {
            source: TIMESCALE_JOB_RUNS_SOURCE.into(),
            state: culprit_model::coverage::SourceState::Unavailable,
            complete_scope: false,
            native_rows: 0,
            observed_rows: 0,
            stopped: None,
            error_code: Some(culprit_model::error::ErrorCode::PermissionDenied),
        }],
        run_records: 0,
        step_records: 0,
        error_records: 0,
        last_start_records: 0,
        active_window_records: 0,
        utc_placed_records: 0,
        unplaced_records: 0,
        omitted_entries: 0,
    };
    header.change_evaluations.push(DerivedChangeEvaluation::JobExecutions { input: 0, assessment });
    header.analysis_id = header.expected_analysis_id().unwrap();
    assert!(header.is_valid());
    let original = header.analysis_id.clone();
    let DerivedChangeEvaluation::JobExecutions { assessment, .. } = &mut header.change_evaluations[0] else { panic!() };
    assessment.read_complete = false;
    header.analysis_id = header.expected_analysis_id().unwrap();
    assert_ne!(header.analysis_id, original, "the selected assessment participates in immutable analysis identity");
    assert!(header.is_valid());
    let encoded = serde_json::to_value(&header.change_evaluations[0]).unwrap();
    assert_eq!(encoded["scope"], "job-executions");
    assert!(encoded.get("previous_input").is_none());
    let mut impersonated = encoded;
    impersonated["scope"] = serde_json::json!("settings");
    assert!(serde_json::from_value::<DerivedChangeEvaluation>(impersonated).is_err());
    header.change_evaluations.push(header.change_evaluations[0].clone());
    header.analysis_id = header.expected_analysis_id().unwrap();
    assert!(!header.is_valid());
}

#[test]
fn shared_worker_query_retains_member_and_native_database_label_without_target_or_sql_causal_authority() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let actor = ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "native-login".into() },
        request: Some(NativeActivityIdentity { id: "0".into(), generation: "native-request".into() }),
        transaction: None,
    };
    let member = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("native-server"),
        native: NativeIdentity::new("native-instance"),
    };
    let mut query = DerivedIncidentQuery {
        causal_role: Some(DerivedCausalRole::new(DerivedCausalRoleKind::AssignedWorkerContributor)),
        identity: Some(DerivedQueryIdentity::SharedActivity {
            member_id: member.telemetry_id().unwrap(),
            member_kind: member.kind,
            actor,
            statement: None,
            database: Some("foreign <db>".into()),
        }),
        sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        caller: None,
        evidence: vec![reference("original")],
    };
    assert!(query.is_valid());
    let copy: DerivedIncidentQuery = serde_json::from_slice(&serde_json::to_vec(&query).unwrap()).unwrap();
    assert_eq!(copy, query);
    assert!(copy.identity.as_ref().unwrap().shared_scope_label().unwrap().contains("foreign <db>"));
    query.sql = culprit_model::plan::DefinitionPayload::sql_with_grammar(
        "SELECT 1",
        crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
    );
    assert!(!query.is_valid(), "resource assignment never proves acquiring SQL");
    query.sql = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let Some(DerivedQueryIdentity::SharedActivity { member_id, .. }) = &mut query.identity else { panic!() };
    member_id.clear();
    assert!(!query.is_valid(), "a database label cannot replace missing shared member identity");
}

#[test]
fn settings_assessment_is_explicit_and_cannot_impersonate_a_query_population_or_unbound_input() {
    let mut header = description();
    header.inputs[0].role = DerivedInputRole::Catalog;
    header.finding_evaluations = DerivedFindingEvaluations {
        checks: vec![],
        assessments: vec![DerivedFindingAssessment {
            input: 0,
            scope: DerivedFindingScope::Settings,
            checks: vec![],
            limitations: vec![],
            catalog_inputs: vec![],
        }],
        assessment_count: 1,
        omitted_assessments: 0,
    };
    header.analysis_id = header.expected_analysis_id().unwrap();
    assert!(header.is_valid());
    let encoded = serde_json::to_string(&header.finding_evaluations).unwrap();
    assert!(encoded.contains("settings"));
    assert!(!encoded.contains("query-history"));
    header.finding_evaluations.assessments[0].input = 1;
    assert!(!header.is_valid());
    header.finding_evaluations.assessments[0].input = 0;
    header.inputs[0].role = DerivedInputRole::Observation;
    header.analysis_id = header.expected_analysis_id().unwrap();
    assert!(!header.is_valid(), "settings evaluation requires its own catalog capture role");
}

#[test]
fn statement_counter_assessment_binds_observation_input_without_claiming_query_history_or_settings() {
    let mut header = description();
    header.inputs[0].role = DerivedInputRole::Observation;
    header.finding_evaluations = DerivedFindingEvaluations {
        checks: vec![],
        assessments: vec![DerivedFindingAssessment {
            input: 0,
            scope: DerivedFindingScope::StatementCounters,
            checks: vec![],
            limitations: vec![culprit_model::derived_diagnosis::CollectedAnalysisLimit::MissingQueryDefinition],
            catalog_inputs: vec![],
        }],
        assessment_count: 1,
        omitted_assessments: 0,
    };
    header.output_coverage.findings =
        DerivedOutputCoverage::ContextUnavailable { reason: DerivedOutputGap::AnalysisSourceUnavailable };
    header.analysis_id = header.expected_analysis_id().unwrap();
    assert!(header.is_valid());
    let encoded = serde_json::to_string(&header.finding_evaluations).unwrap();
    assert!(encoded.contains("statement-counters"));
    assert!(!encoded.contains("query-history"));
    header.inputs[0].role = DerivedInputRole::Catalog;
    header.analysis_id = header.expected_analysis_id().unwrap();
    assert!(!header.is_valid());
    header.inputs[0].role = DerivedInputRole::Observation;
    header.finding_evaluations.assessments[0].input = 1;
    header.analysis_id = header.expected_analysis_id().unwrap();
    assert!(!header.is_valid(), "an assessment cannot outlive or invent its original capture input");
}

#[test]
fn original_activity_receipt_accepts_db_reported_client_metadata() {
    let client = ActivityClient { application: Some("reported application".into()), user: None, host: None };
    let actor = ActivityKey {
        session: NativeActivityIdentity { id: "55".into(), generation: "login-1".into() },
        request: Some(NativeActivityIdentity { id: "0".into(), generation: "req-1".into() }),
        transaction: None,
    };
    let mut reference = reference("original");
    reference.stream = TelemetryStream::ActivityObservations;
    reference.batch_id = batch_id("original", TelemetryStream::ActivityObservations).unwrap();
    reference.native_key = NativeRecordIdentity::Activity(actor);
    let caller = DerivedCaller { client: Some(client), session_context: None, evidence: reference };
    assert!(caller.is_valid());
}

#[test]
fn retained_incidents_cannot_change_target_under_the_same_analysis_and_engine() {
    use culprit_evidence::original_projection::validate_native_records;

    let roster = culprit_portable_roster::builtin_roster();
    let mut header = description();
    header.counts.incidents = 1;
    let mut source = CollectionDescription {
        target: database().into(),
        partition: SourcePartition::Target,
        source: DERIVED_DIAGNOSIS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::DerivedDiagnosis(Box::new(header)),
    };
    let owner = crate::test_support::engine(&roster, &source.target.engine());
    let capture = capture("derived").capture;
    let row = TelemetryRecord::DerivedIncident(Box::new(incident()));
    let record = ExportedRecord::new_in(&source, &capture, row.clone(), owner).unwrap();
    validate_native_records(&source, [&record]).unwrap();

    let mut other = database();
    other.database = "another-database".into();
    source.target = other.into();
    assert!(source.partition_is_consistent());
    assert!(ExportedRecord::new_in(&source, &capture, row, owner).is_err());
    assert!(validate_native_records(&source, [&record]).is_err());
}
