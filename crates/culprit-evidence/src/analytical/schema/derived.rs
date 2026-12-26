//! Derived diagnosis outputs use the same canonical range, projection and receipt contract as raw streams.
//! Details is the whole bounded, redacted typed DTO, not a destination-specific reconstruction or native fact.
use super::*;
use culprit_model::{derived_diagnosis::DerivedClaimKind, finding::RecordedFindingMessages};
use culprit_protocol::derived_diagnosis::{AnsweredStatement, DerivedAnswer, DerivedCase, DerivedClaim};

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
        judged_read_until => "JudgedReadUntil": required Timestamp,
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

// The same in both tables, so that one query reads incidents and findings alike.
columns! {
    Answer {
        case_id => "CaseId": required String,
        title => "Title": required String,
        headline => "Headline": optional String,
        score => "Score": required Real,
        attribution_status => "AttributionStatus": required String,
        confidence => "Confidence": required String,
        confidence_reasons => "ConfidenceReasons": required JsonContainer,
        sql => "Sql": optional String,
        sql_kind => "SqlKind": optional String,
        query_ids => "QueryIds": required JsonContainer,
        plan_ids => "PlanIds": required JsonContainer,
        shares => "Shares": required JsonContainer,
        shares_over_day => "SharesOverDay": required JsonContainer,
        waiting => "Waiting": optional JsonContainer,
        claims => "Claims": required JsonContainer,
        participants => "Participants": required JsonContainer,
        wait_edges => "WaitEdges": required JsonContainer,
        shared_waits => "SharedWaits": required JsonContainer,
        responsible_parts => "ResponsibleParts": required JsonContainer,
        caveats => "Caveats": required JsonContainer,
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
        developer_action => "DeveloperAction": required String,
        verification => "Verification": required String,
    }
}

columns! {
    Finding {
        finding_id => "FindingId": required String,
        check_id => "CheckId": required String,
        subject_id => "SubjectId": required String,
        category => "Category": required String,
        severity => "Severity": required String,
        actionability => "Actionability": required String,
        summary => "Summary": required String,
        subject => "Subject": required JsonContainer,
        impact => "Impact": required JsonContainer,
        metrics => "Metrics": required JsonContainer,
        affected_queries => "AffectedQueries": required JsonContainer,
        outlook => "Outlook": optional JsonContainer,
        developer_action => "DeveloperAction": optional JsonContainer,
        verification => "Verification": required JsonContainer,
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
    LogicalSchema::new(
        "CulpritIncidentsV1",
        common.iter().chain(Diagnosis::FIELDS).chain(Incident::FIELDS).chain(Answer::FIELDS).copied(),
    )
}
pub fn findings(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new(
        "CulpritFindingsV1",
        common.iter().chain(Diagnosis::FIELDS).chain(Finding::FIELDS).chain(Answer::FIELDS).copied(),
    )
}
pub fn changes(common: &[Field]) -> Result<LogicalSchema> {
    LogicalSchema::new("CulpritChangesV1", common.iter().chain(Diagnosis::FIELDS).chain(Change::FIELDS).copied())
}

fn append_diagnosis(
    description: &culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription,
    [seen_from, seen_until]: [&str; 2],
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
        original_observed_from: cell(seen_from)?,
        original_observed_until: cell(seen_until)?,
        judged_read_until: cell(&description.judged_read_until)?,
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

/// A sentence and what it may be used for. How it is translated stays in the details.
#[derive(serde::Serialize)]
struct ShownClaim<'a> {
    kind: DerivedClaimKind,
    text: &'a str,
}

impl<'a> ShownClaim<'a> {
    fn new(claim: &'a DerivedClaim) -> Self {
        Self { kind: claim.kind, text: claim.text.text() }
    }
}

fn append_answer(answer: &DerivedAnswer, output: &mut ProjectedRow) -> Result<()> {
    // Everybody who took part names the rows, so the details alone say from which captures they were kept. They also have
    // what the machines had left: no column may let it pass for the cause.
    let DerivedCase { headline, status, confidence, impact, claims, machines: _, participants, kept_captures: _ } =
        &answer.case;
    let statement = answer.statement.as_ref();
    let ids = |list: fn(&AnsweredStatement) -> Vec<&str>| cell(&statement.map(list).unwrap_or_default());
    Answer {
        case_id: cell(&answer.case_id)?,
        title: cell(&answer.title)?,
        headline: cell(&headline.as_deref())?,
        score: cell(&impact.score)?,
        attribution_status: cell(status)?,
        confidence: cell(&confidence.level)?,
        confidence_reasons: cell(&confidence.reasons.iter().map(|reason| reason.text()).collect::<Vec<_>>())?,
        sql: cell(&statement.and_then(|shown| shown.sql.as_ref()))?,
        sql_kind: cell(&statement.map(|shown| shown.kind))?,
        query_ids: ids(|shown| shown.queries.iter().map(|query| query.query_id.as_str()).collect())?,
        plan_ids: ids(|shown| shown.plans.iter().map(|plan| plan.plan_id.as_str()).collect())?,
        shares: cell(&impact.shares)?,
        shares_over_day: cell(&impact.over_day)?,
        waiting: cell(&impact.waiting)?,
        claims: cell(&claims.iter().map(ShownClaim::new).collect::<Vec<_>>())?,
        participants: cell(&participants.entries)?,
        wait_edges: cell(&participants.edges)?,
        shared_waits: cell(&participants.shared_waits)?,
        responsible_parts: cell(&participants.parts)?,
        caveats: cell(&answer.limits)?,
    }
    .append_to(output)
}

pub fn project_incident(
    description: &culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription,
    row: &culprit_protocol::derived_diagnosis::DerivedIncident,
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
        developer_action: cell(&row.developer_action)?,
        verification: cell(&row.verification)?,
    }
    .append_to(output)?;
    append_answer(&row.answer(), output)?;
    // The analysis has the time of all its incidents. Each of them has its own polls.
    let seen = [entry.first_seen_at.as_str(), entry.last_seen_at.as_str()];
    append_diagnosis(description, seen, &row.analysis_id, &row.database, &row.display, cell(row)?, output)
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
        subject_id: cell(&row.identity.subject)?,
        category: cell(&finding.category)?,
        severity: cell(&finding.severity)?,
        actionability: cell(&finding.actionability)?,
        summary: cell(&finding.summary)?,
        subject: cell(&finding.subject)?,
        impact: cell(&finding.impact)?,
        metrics: cell(&finding.metrics)?,
        affected_queries: cell(&finding.queries)?,
        outlook: cell(&finding.facts.finding_outlook())?,
        developer_action: cell(&finding.fix)?,
        verification: cell(&finding.verify)?,
        inactive: cell(&finding.inactive)?,
        guidance: cell(&row.guidance)?,
        original_references: cell(&row.inputs)?,
    }
    .append_to(output)?;
    append_answer(&row.answer(), output)?;
    let seen = [description.observed_from.as_str(), description.observed_until.as_str()];
    append_diagnosis(description, seen, &row.analysis_id, &row.database, &row.display, cell(row)?, output)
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
    let seen = [description.observed_from.as_str(), description.observed_until.as_str()];
    append_diagnosis(description, seen, &row.analysis_id, &row.database, &row.display, cell(row)?, output)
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
        finding::Confidence,
        i18n::MessageValue,
        identity::DatabaseIdentity,
        plan::digest,
    };
    use culprit_protocol::{
        DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle, EpisodeRevision,
        IncidentDatabaseSelector, NativeRecordIdentity, REPRESENTATION_VERSION, TelemetryStream, batch_id,
        collector_fleet::DiagnosticAnalysisIssue,
        derived_diagnosis::{
            CaseVerdict, DerivedConfidence, DerivedDiagnosisDescription, DerivedImpact, DerivedIncident,
            DerivedInputReference, messages::DerivedIncidentMessages,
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
            manifest_sha256: digest(b"original").into(),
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
            judged_read_from: "2026-11-21T10:00:00Z".into(),
            judged_read_until: "2026-11-21T10:01:00Z".into(),
            inputs: vec![DerivedInputReference {
                capture: capture.clone(),
                role: DerivedInputRole::Revision,
                catalog: None,
            }],
            origin: AnalysisOrigin::Collected,
            finding_evaluations: Default::default(),
            change_evaluations: vec![],
            context_issues: vec![],
            left_out: None,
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
            origin: Default::default(),
            capture: capture.capture,
            manifest_sha256: capture.manifest_sha256,
            source_scope_id: capture.source_scope_id,
            stream: TelemetryStream::OperationalSamples,
            native_key: NativeRecordIdentity::Operational {
                source: "culprit.diagnostics".into(),
                key: digest(b"revision"),
            },
            batch_id: batch_id("original", TelemetryStream::OperationalSamples).unwrap(),
            record_id: digest(b"record").into(),
            payload_sha256: digest(b"payload").into(),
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
            moments: None,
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
        let messages =
            DerivedIncidentMessages::for_entry(&entry, None, None, culprit_model::message!("view.synthesis.verify"));
        let row = DerivedIncident {
            analysis_id: description.analysis_id.clone(),
            engine: EngineId::from_static("fixture-first"),
            database: Some(IncidentDatabaseSelector::from_route(&db).unwrap()),
            display,
            entry,
            original_interval: None,
            revision_reference: reference,
            victim_summary: messages.victim_summary.render(),
            earlier: None,
            case: DerivedCase::new(
                CaseVerdict {
                    status: DerivedAttributionStatus::Unestablished,
                    headline: None,
                    confidence: DerivedConfidence { level: Confidence::Low, reasons: Vec::new() },
                    impact: DerivedImpact { score: 0.0, waiting: None, shares: vec![], over_day: vec![] },
                },
                Vec::new(),
                Default::default(),
            ),
            developer_action: messages.developer_action.render(),
            verification: messages.verification.render(),
            messages,
        };
        let details = serde_json::to_value(&row).unwrap();
        let sha256 = digest(&serde_json::to_vec(&details).unwrap());
        // The analysis also tells about an incident that was there for longer.
        description.observed_from = "2026-11-21T08:00:00Z".into();
        description.observed_until = "2026-11-21T10:30:00Z".into();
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
        assert_eq!(value("OriginalObservedFrom"), row.entry.first_seen_at.as_str());
        assert_eq!(value("OriginalObservedUntil"), row.entry.last_seen_at.as_str());
    }
}
