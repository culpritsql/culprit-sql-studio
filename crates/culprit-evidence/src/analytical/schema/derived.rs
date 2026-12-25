//! Derived diagnosis outputs use the same canonical range, projection and receipt contract as raw streams.
//! Details is the whole bounded, redacted typed DTO, not a destination-specific reconstruction or native fact.
use super::*;

mod details;

columns! {
    Diagnosis {
        change_evaluations => "ChangeEvaluations": required JsonContainer,
        finding_evaluations => "FindingEvaluations": required JsonContainer,
        context_issues => "ContextIssues": required JsonContainer,
        output_coverage => "OutputCoverage": required JsonContainer,
        output_limitations => "OutputLimitations": required JsonContainer,
        analysis_id => "AnalysisId": required String,
        analyzer => "Analyzer": required JsonContainer,
        rules_version => "RulesVersion": required String,
        language => "Language": required String,
        analysis_origin => "AnalysisOrigin": required String,
        input_read_complete => "InputReadComplete": required Bool,
        input_references => "InputReferences": required JsonContainer,
        original_observed_from => "OriginalObservedFrom": required Timestamp,
        original_observed_until => "OriginalObservedUntil": required Timestamp,
        recorded_at => "RecordedAt": required Timestamp,
        database_selector => "DatabaseSelector": optional String,
        connection_alias => "ConnectionAlias": required String,
        environment => "Environment": optional String,
        database_name => "DatabaseName": optional String,
        detail_state => "DetailState": required String,
        detail_sha256 => "DetailSha256": required String,
        details => "Details": required JsonContainer,
    }
}

columns! {
    Incident {
        episode_id => "EpisodeId": required String,
        controller_version => "ControllerVersion": required Long,
        revision_id => "RevisionId": required String,
        revision => "Revision": required ExactCounter,
        previous_revision => "PreviousRevision": optional String,
        target_id => "TargetId": required String,
        target_scope => "TargetScope": required String,
        original_scope_id => "OriginalScopeId": required String,
        original_scope => "OriginalScope": required String,
        original_source => "OriginalSource": required String,
        title => "Title": required String,
        phase => "Phase": required String,
        lifecycle => "Lifecycle": required String,
        enrichment_status => "EnrichmentStatus": required String,
        original_recorded_at => "OriginalRecordedAt": required Timestamp,
        native_first_seen_at => "NativeFirstSeenAt": required String,
        native_last_seen_at => "NativeLastSeenAt": required String,
        original_interval_id => "OriginalIntervalId": optional String,
        original_interval_from => "OriginalIntervalFrom": optional Timestamp,
        original_interval_until => "OriginalIntervalUntil": optional Timestamp,
        original_reference => "OriginalReference": required JsonContainer,
        victim_summary => "VictimSummary": required String,
        affected_queries => "AffectedQueries": required JsonContainer,
        culprit_queries => "CulpritQueries": required JsonContainer,
        candidate_queries => "CandidateQueries": required JsonContainer,
        attribution_status => "AttributionStatus": required String,
        mechanism => "Mechanism": optional String,
        developer_action => "DeveloperAction": required String,
        verification => "Verification": required String,
        caller => "Caller": optional JsonContainer,
    }
}

columns! {
    Finding {
        finding_id => "FindingId": required String,
        check_id => "CheckId": required String,
        category => "Category": required String,
        severity => "Severity": required String,
        actionability => "Actionability": required String,
        confidence => "Confidence": required String,
        title => "Title": required String,
        summary => "Summary": required String,
        subject => "Subject": required JsonContainer,
        impact => "Impact": required JsonContainer,
        metrics => "Metrics": required JsonContainer,
        affected_queries => "AffectedQueries": required JsonContainer,
        original_query => "OriginalQuery": optional JsonContainer,
        established_cause => "EstablishedCause": optional JsonContainer,
        developer_action => "DeveloperAction": optional JsonContainer,
        verification => "Verification": required JsonContainer,
        caveats => "Caveats": required JsonContainer,
        inactive => "Inactive": required Bool,
        guidance => "Guidance": required String,
        original_references => "OriginalReferences": required JsonContainer,
    }
}

columns! {
    Change {
        change_id => "ChangeId": required String,
        change_kind => "ChangeKind": required String,
        original_source => "OriginalSource": required String,
        action => "Action": optional String,
        changed_at => "ChangedAt": required String,
        changed_after => "ChangedAfter": optional String,
        changed_until => "ChangedUntil": optional String,
        title => "Title": required String,
        detail => "Detail": optional String,
        table_name => "TableName": optional String,
        object_name => "ObjectName": optional String,
        original_references => "OriginalReferences": required JsonContainer,
    }
}

pub fn incidents(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritIncidentsV1", common.iter().chain(Diagnosis::FIELDS).chain(Incident::FIELDS).copied())
}
pub fn findings(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritFindingsV1", common.iter().chain(Diagnosis::FIELDS).chain(Finding::FIELDS).copied())
}
pub fn changes(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritChangesV1", common.iter().chain(Diagnosis::FIELDS).chain(Change::FIELDS).copied())
}

fn append_diagnosis(
    description: &culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription,
    analysis_id: &str,
    database: &Option<culprit_protocol::IncidentDatabaseSelector>,
    display: &culprit_model::derived_diagnosis::DerivedDisplayContext,
    details: serde_json::Value,
    output: &mut ProjectedRow,
) -> Result<()> {
    Diagnosis {
        change_evaluations: cell(&description.change_evaluations)?,
        finding_evaluations: cell(&description.finding_evaluations)?,
        context_issues: cell(&description.context_issues)?,
        output_coverage: cell(&description.output_coverage)?,
        output_limitations: cell(&culprit_model::i18n::scope("en", || description.limitations()))?,
        analysis_id: cell(analysis_id)?,
        analyzer: cell(&description.analyzer)?,
        rules_version: cell(&description.rules_version)?,
        language: cell(&description.language)?,
        analysis_origin: cell(&description.origin)?,
        input_read_complete: cell(&description.input_read_complete)?,
        input_references: cell(&description.inputs)?,
        original_observed_from: cell(&description.observed_from)?,
        original_observed_until: cell(&description.observed_until)?,
        recorded_at: cell(&description.recorded_at)?,
        database_selector: cell(database)?,
        connection_alias: cell(&display.connection_alias)?,
        environment: cell(&display.environment)?,
        database_name: cell(&display.database_name)?,
        detail_state: serde_json::Value::String(Diagnosis::RETAINED.into()),
        detail_sha256: Diagnosis::detail_digest(&details)?,
        details,
    }
    .append_to(output)
}

pub fn project_incident<S: serde::Serialize, C: serde::Serialize>(
    description: &culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription,
    row: &culprit_protocol::derived_diagnosis::DerivedIncident<S, C>,
    output: &mut ProjectedRow,
) -> Result<()> {
    let entry = &row.entry;
    let interval = row.original_interval.as_ref();
    Incident {
        episode_id: cell(&entry.episode_id)?,
        controller_version: cell(&entry.controller_version)?,
        revision_id: cell(&entry.revision_id)?,
        revision: cell(&entry.revision)?,
        previous_revision: cell(&entry.previous_revision)?,
        target_id: cell(&entry.target_id)?,
        target_scope: cell(&entry.target_scope)?,
        original_scope_id: cell(&entry.scope_id)?,
        original_scope: cell(&entry.scope)?,
        original_source: cell(&entry.source)?,
        title: cell(&entry.title)?,
        phase: cell(&entry.phase)?,
        lifecycle: cell(&entry.lifecycle)?,
        enrichment_status: cell(&entry.analysis)?,
        original_recorded_at: cell(&entry.recorded_at)?,
        native_first_seen_at: cell(&entry.first_seen_at)?,
        native_last_seen_at: cell(&entry.last_seen_at)?,
        original_interval_id: cell(&interval.map(|window| &window.native_id))?,
        original_interval_from: cell(&interval.map(|window| &window.from))?,
        original_interval_until: cell(&interval.map(|window| &window.until))?,
        original_reference: cell(&row.revision_reference)?,
        victim_summary: cell(&row.victim_summary)?,
        affected_queries: cell(&row.affected_queries)?,
        culprit_queries: cell(&row.culprit_queries)?,
        candidate_queries: cell(&row.candidate_queries)?,
        attribution_status: cell(&row.attribution_status)?,
        mechanism: cell(&row.mechanism)?,
        developer_action: cell(&row.developer_action)?,
        verification: cell(&row.verification)?,
        caller: cell(&row.caller)?,
    }
    .append_to(output)?;
    append_diagnosis(description, &row.analysis_id, &row.database, &row.display, cell(row)?, output)
}

pub fn project_finding<F: culprit_protocol::derived_diagnosis::RecordedFinding>(
    description: &culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription,
    row: &culprit_protocol::derived_diagnosis::DerivedFinding<F>,
    output: &mut ProjectedRow,
) -> Result<()> {
    let finding = &row.finding;
    Finding {
        finding_id: cell(&finding.id)?,
        check_id: cell(&finding.check)?,
        category: cell(&finding.category)?,
        severity: cell(&finding.severity)?,
        actionability: cell(&finding.actionability)?,
        confidence: cell(&finding.confidence)?,
        title: cell(&finding.title)?,
        summary: cell(&finding.summary)?,
        subject: cell(&finding.subject)?,
        impact: cell(&finding.impact)?,
        metrics: cell(&finding.metrics)?,
        affected_queries: cell(&finding.queries)?,
        original_query: cell(&row.query)?,
        established_cause: cell(&row.cause)?,
        developer_action: cell(&finding.fix)?,
        verification: cell(&finding.verify)?,
        caveats: cell(&finding.caveats)?,
        inactive: cell(&finding.inactive)?,
        guidance: cell(&row.guidance)?,
        original_references: cell(&row.inputs)?,
    }
    .append_to(output)?;
    append_diagnosis(description, &row.analysis_id, &row.database, &row.display, cell(row)?, output)
}

pub fn project_change<N: serde::Serialize>(
    description: &culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription,
    row: &culprit_protocol::derived_diagnosis::DerivedChange<N>,
    output: &mut ProjectedRow,
) -> Result<()> {
    let change = &row.change;
    Change {
        change_id: cell(&change.id)?,
        change_kind: cell(&change.kind)?,
        original_source: cell(&change.source)?,
        action: cell(&change.action)?,
        changed_at: cell(&change.at)?,
        changed_after: cell(&change.after)?,
        changed_until: cell(&change.until)?,
        title: cell(&change.title.text())?,
        detail: cell(&change.detail.as_ref().map(|detail| detail.text()))?,
        table_name: cell(&change.table)?,
        object_name: cell(&change.object)?,
        original_references: cell(&row.inputs)?,
    }
    .append_to(output)?;
    append_diagnosis(description, &row.analysis_id, &row.database, &row.display, cell(row)?, output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        CaptureIdentity, CaptureRevision, ComponentVersion, EngineId, MeasurementScope, UtcInstant,
        analysis_provenance::AnalysisOrigin,
        derived_diagnosis::{
            DerivedAttributionStatus, DerivedDiagnosisCounts, DerivedDisplayContext, DerivedInputRole,
            DerivedOutputCoverage, DerivedOutputCoverageSet,
        },
        i18n::MessageValue,
        identity::DatabaseIdentity,
        plan::digest,
    };
    use culprit_protocol::{
        DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle, EpisodeRevision,
        IncidentDatabaseSelector, NativeRecordIdentity, REPRESENTATION_VERSION, TelemetryStream, batch_id,
        collector_fleet::DiagnosticAnalysisIssue,
        derived_diagnosis::{
            DerivedDiagnosisDescription, DerivedIncident, DerivedInputReference, messages::DerivedIncidentMessages,
        },
        reports::incident_history_report::IncidentHistoryEntry,
    };
    use serde_json::Value;

    #[test]
    fn complete_incident_and_digest_match_the_retained_dto() {
        let capture = DiagnosticCaptureRef {
            capture: CaptureIdentity {
                observation_id: "original".into(),
                revision: Some(CaptureRevision {
                    outbox_id: "controlled-owner".into(),
                    owner_epoch: "1".into(),
                    sequence: "1".into(),
                }),
            },
            manifest_sha256: digest(b"original"),
            source_scope_id: digest(b"controlled-scope"),
        };
        let display = DerivedDisplayContext {
            connection_alias: "Production alias".into(),
            environment: Some("prod".into()),
            database_name: None,
        };
        let mut description = DerivedDiagnosisDescription {
            analysis_id: String::new(),
            analyzer: ComponentVersion {
                component: "controlled-analyzer".into(),
                version: Some("1".into()),
                revision: None,
            },
            rules_version: "rules-1".into(),
            language: "en".into(),
            display: display.clone(),
            recorded_at: "2026-11-21T11:00:00Z".into(),
            observed_from: "2026-11-21T10:00:00Z".into(),
            observed_until: "2026-11-21T10:01:00Z".into(),
            inputs: vec![DerivedInputReference {
                capture: capture.clone(),
                role: DerivedInputRole::Revision,
                catalog: None,
            }],
            origin: AnalysisOrigin::Collected,
            finding_evaluations: Default::default(),
            change_evaluations: vec![],
            context_issues: vec![],
            input_read_complete: true,
            counts: DerivedDiagnosisCounts { incidents: 1, findings: 0, changes: 0 },
            output_coverage: DerivedOutputCoverageSet {
                incidents: DerivedOutputCoverage::Evaluated,
                findings: DerivedOutputCoverage::Evaluated,
                changes: DerivedOutputCoverage::Evaluated,
            },
        };
        description.analysis_id = description.expected_analysis_id().unwrap();
        let db = DatabaseIdentity::server(EngineId::from_static("mssql"), "app", "fixture.invalid", 1433, None);
        let reference = DiagnosticEvidenceRef {
            capture: capture.capture,
            manifest_sha256: capture.manifest_sha256,
            source_scope_id: capture.source_scope_id,
            stream: TelemetryStream::OperationalSamples,
            native_key: NativeRecordIdentity::Operational {
                source: "culprit.diagnostics".into(),
                key: digest(b"revision"),
            },
            batch_id: batch_id("original", TelemetryStream::OperationalSamples).unwrap(),
            record_id: digest(b"record"),
            payload_sha256: digest(b"payload"),
            representation_version: REPRESENTATION_VERSION,
            row_ordinal: 0,
        };
        let entry = IncidentHistoryEntry {
            controller_version: 1,
            revision_id: digest(b"revision"),
            episode_id: digest(b"episode"),
            target_id: db.telemetry_id().unwrap(),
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
            previous_revision: Some(EpisodeRevision::FIRST),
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
            first_seen_at: UtcInstant::parse("2026-11-21T10:00:00Z").unwrap(),
            last_seen_at: UtcInstant::parse("2026-11-21T10:01:00Z").unwrap(),
            recorded_at: UtcInstant::parse("2026-11-21T10:02:00Z").unwrap(),
            original: None,
            evidence: vec![],
            input_references: 1,
            followup_recipe: None,
            followup_recipe_version: None,
            issue: Some(DiagnosticAnalysisIssue::EvidenceUnavailable),
            reasons: vec![],
            next_step: culprit_model::message!("view.incident_history.next.incomplete").into(),
        };
        let messages = DerivedIncidentMessages::for_entry(
            &entry,
            None,
            None,
            None,
            culprit_model::message!("view.synthesis.verify"),
        );
        let row: DerivedIncident<(), ()> = DerivedIncident {
            analysis_id: description.analysis_id.clone(),
            database: Some(IncidentDatabaseSelector::from_route(&db).unwrap()),
            display,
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
        };
        let details = serde_json::to_value(&row).unwrap();
        let sha256 = digest(&serde_json::to_vec(&details).unwrap());
        let mut output = ProjectedRow::default();
        project_incident(&description, &row, &mut output).unwrap();
        let schema = incidents(&[]).unwrap();
        schema.project(&output).unwrap();
        let value = |name| schema.fields().iter().find(|field| field.name == name).unwrap().value(&output).unwrap();
        assert_eq!(value("Details"), &details);
        assert_eq!(value("DetailSha256"), &Value::String(sha256));
        assert_eq!(value("DetailState"), "retained");
        assert_eq!(value("Revision"), "2");
        assert_eq!(value("OriginalIntervalFrom"), &Value::Null);
    }
}
