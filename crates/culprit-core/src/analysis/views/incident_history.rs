//! Immutable revisions are history, not a reconstruction of the live controller's working set.

use crate::telemetry::MssqlDiagnosticSignal;
use crate::telemetry::PostgresDiagnosticSignal;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{
    ActivityCondition, DiagnosticAnalysisStatus, DiagnosticEvidenceRef, DiagnosticLifecycle, NativeRecordIdentity,
    SourceWorkState, collector_fleet::DiagnosticAnalysisIssue,
};

use crate::telemetry::*;
use culprit_model::coverage::SourceState;
use culprit_model::{Result, format, locate_error, t};
use culprit_model::{
    i18n::{Message, MessageValue, ReportText},
    message,
};
use culprit_protocol::derived_diagnosis::DerivedDiagnosisDescription;
use culprit_protocol::reports::incident_history_report::{
    IncidentHistoryEntry, IncidentHistoryEvidence, IncidentHistoryProvenance, IncidentHistoryReport,
    selection::{Revision, ordered},
};
mod mssql;

/// Authenticated callers supply the receipt for this exact revision body. Imported rows deliberately have none.
#[derive(PartialEq)]
pub struct HistoryRevision<'a> {
    pub revision: &'a DiagnosticRevision,
    pub original: Option<&'a DiagnosticEvidenceRef>,
}

impl HistoryRevision<'_> {
    /// A sparse read authenticates the controller fields available in this row.
    /// Predecessor selection and translated text belong to the separate report read.
    pub(crate) fn matches_recorded_entry(
        &self,
        entry: &IncidentHistoryEntry,
        description: &DerivedDiagnosisDescription,
    ) -> Result<bool> {
        let Some(reference) = self.original else { return Ok(false) };
        let revision = self.revision;
        let episode = &revision.episode;
        let intent = revision.investigation.as_ref().map(|event| &event.intent);
        Ok(entry.original.as_ref() == Some(reference)
            && revision.controller_version == entry.controller_version
            && revision.id == entry.revision_id
            && episode.id == entry.episode_id
            && episode.scope.target.telemetry_id()? == entry.target_id
            && episode.scope.target.measurement_scope() == entry.target_scope
            && episode.scope.key()? == entry.scope_id
            && episode.scope.source == entry.source
            && episode.scope.measurement_scope == entry.scope
            && episode.revision == entry.revision
            && revision.previous_revision == entry.previous_revision
            && episode.lifecycle == entry.lifecycle
            && episode.analysis == entry.analysis
            && episode.issue == entry.issue
            && episode.first_seen_at == entry.first_seen_at
            && episode.last_seen_at == entry.last_seen_at
            && revision.analyzed_at == entry.recorded_at
            && revision.inputs.len() == entry.input_references as usize
            && intent.map(|intent| intent.qualification.recipe_id()) == entry.followup_recipe.as_deref()
            && intent.map(|intent| intent.qualification.recipe_version()) == entry.followup_recipe_version
            && description.matches_history_links(
                &entry.evidence,
                &evidence_links(revision, IncidentHistoryProvenance::AuthenticatedCapture),
            ))
    }
}

pub fn explain(
    selected: &[HistoryRevision<'_>],
    provenance: IncidentHistoryProvenance,
    read_complete: bool,
) -> Result<IncidentHistoryReport> {
    let revisions = selected.iter().map(|item| {
        let revision = item.revision;
        if !revision.is_valid() || !receipt_matches(item, provenance) {
            return Err(locate_error!(invalid()));
        }
        Ok(Revision {
            controller: revision.controller_version,
            episode: &revision.episode.id,
            number: revision.episode.revision,
            value: item,
        })
    });
    let entries = ordered(revisions)?
        .map(|(item, predecessor_selected)| entry(item, provenance, predecessor_selected))
        .collect::<Result<Vec<_>>>()?;
    let mut limitations = vec![
        t!("view.incident_history.limit.selection"),
        t!("view.incident_history.limit.groups"),
        t!("view.incident_history.limit.clocks"),
        t!("view.incident_history.limit.references"),
        t!("view.incident_history.limit.actions"),
    ];
    limitations.push(match provenance {
        IncidentHistoryProvenance::AuthenticatedCapture => t!("view.incident_history.limit.authenticated"),
        IncidentHistoryProvenance::ImportedArtifact => t!("view.incident_history.limit.imported"),
    });
    if !read_complete {
        limitations.push(t!("view.incident_history.limit.partial"));
    }
    let source_state = match provenance {
        IncidentHistoryProvenance::AuthenticatedCapture => {
            Some(if read_complete { SourceState::Collected } else { SourceState::Partial })
        }
        IncidentHistoryProvenance::ImportedArtifact => None,
    };
    Ok(IncidentHistoryReport {
        provenance,
        selected_read_complete: read_complete,
        source_state,
        source_reason: None,
        title: t!("view.incident_history.title"),
        summary: t!("view.incident_history.summary", count = format::digits(entries.len().to_string())),
        limitations,
        entries,
    })
}

fn receipt_matches(item: &HistoryRevision<'_>, provenance: IncidentHistoryProvenance) -> bool {
    match (provenance, item.original) {
        (IncidentHistoryProvenance::ImportedArtifact, None) => true,
        (IncidentHistoryProvenance::AuthenticatedCapture, Some(reference)) => {
            reference.is_valid()
                && matches!(&reference.native_key, NativeRecordIdentity::Operational { source, key }
                if source == DIAGNOSTICS_SOURCE && key == &item.revision.id)
        }
        _ => false,
    }
}

fn entry(
    item: &HistoryRevision<'_>,
    provenance: IncidentHistoryProvenance,
    predecessor_selected: bool,
) -> Result<IncidentHistoryEntry> {
    let revision = item.revision;
    let episode = &revision.episode;
    let evidence = evidence_links(revision, provenance);
    let reasons = recorded_reasons(revision, predecessor_selected);
    let verdict =
        episode.report.as_ref().and_then(DiagnosticReport::original_verdict).and_then(|v| v.detail(&episode.signal));
    Ok(IncidentHistoryEntry {
        controller_version: revision.controller_version,
        revision_id: revision.id.clone(),
        episode_id: episode.id.clone(),
        target_id: episode.scope.target.telemetry_id()?,
        target_scope: episode.scope.target.measurement_scope(),
        scope_id: episode.scope.key()?,
        source: episode.scope.source.clone(),
        scope: episode.scope.measurement_scope,
        scope_label: message!(
            "view.incident_history.native_scope",
            scope = MessageValue::keyword(match episode.scope.measurement_scope {
                culprit_model::MeasurementScope::Database => "database",
                culprit_model::MeasurementScope::Pool => "pool",
                culprit_model::MeasurementScope::Node => "node",
                culprit_model::MeasurementScope::Cluster => "cluster",
                culprit_model::MeasurementScope::Server => "server",
                culprit_model::MeasurementScope::Session => "session",
                culprit_model::MeasurementScope::File => "file",
                culprit_model::MeasurementScope::Unknown => "other",
            })
        )
        .into(),
        revision: episode.revision,
        previous_revision: revision.previous_revision,
        predecessor_selected,
        lifecycle: episode.lifecycle,
        analysis: episode.analysis,
        title: message!(
            "view.incident_history.revision",
            condition =
                verdict.as_ref().map(|v| v.explanation.clone()).unwrap_or_else(|| question_label(&episode.signal)),
            revision = MessageValue::Digits(episode.revision.to_string())
        )
        .into(),
        phase: message!(
            "view.incident_history.phase",
            lifecycle = MessageValue::keyword(lifecycle(episode.lifecycle)),
            analysis = MessageValue::keyword(analysis(episode.analysis))
        )
        .into(),
        first_seen_at: episode.first_seen_at.clone(),
        last_seen_at: episode.last_seen_at.clone(),
        recorded_at: revision.analyzed_at.clone(),
        original: item.original.cloned(),
        evidence,
        input_references: revision.inputs.len() as u32,
        followup_recipe: revision.investigation.as_ref().map(|event| event.intent.qualification.recipe_id().to_owned()),
        followup_recipe_version: revision
            .investigation
            .as_ref()
            .map(|event| event.intent.qualification.recipe_version()),
        issue: episode.issue.clone(),
        reasons: reasons.into_iter().map(ReportText::from).collect(),
        next_step: if let DiagnosticSignal::OriginalObservation {
            condition: DiagnosticOriginalCondition::Provider { incident },
            ..
        } = &episode.signal
        {
            if episode.lifecycle == DiagnosticLifecycle::Resolved {
                incident.verification()
            } else {
                verdict.and_then(|v| v.investigation).unwrap_or_else(|| incident.next_step(episode.lifecycle))
            }
        } else if let Some(next) = episode.source_reads.iter().find_map(|stage| match &stage.state {
            SourceReadStageState::Answered { answer } => answer.history_next_step(),
            _ => None,
        }) {
            next
        } else if episode.analysis == DiagnosticAnalysisStatus::Analyzed {
            message!("view.incident_history.next.analyzed")
        } else {
            message!("view.incident_history.next.incomplete")
        }
        .into(),
    })
}
fn evidence_links(
    revision: &DiagnosticRevision,
    provenance: IncidentHistoryProvenance,
) -> Vec<IncidentHistoryEvidence> {
    let episode = &revision.episode;
    let availability = match provenance {
        IncidentHistoryProvenance::AuthenticatedCapture => message!("view.incident_history.evidence.referenced"),
        IncidentHistoryProvenance::ImportedArtifact => message!("view.incident_history.evidence.unverified"),
    };
    let mut evidence = vec![
        link(message!("view.incident_history.evidence.first"), &episode.first, &availability),
        link(message!("view.incident_history.evidence.latest"), &episode.latest, &availability),
    ];
    if let Some(interval) = episode.signal.counter_interval() {
        evidence.push(link(message!("incident.trend.evidence.baseline"), interval.before(), &availability));
    }
    if let Some(trigger) = episode.signal.replication_pressure() {
        evidence.push(link(message!("incident.trend.evidence.baseline"), &trigger.baseline.reference, &availability));
        evidence.push(link(message!("incident.trend.evidence.increase"), &trigger.increase.reference, &availability));
    }
    if let Some(peak) = &episode.peak {
        evidence.push(link(message!("view.incident_history.evidence.peak"), peak, &availability));
    }
    if let Some(proof) = &episode.recovery {
        evidence.push(IncidentHistoryEvidence {
            label: message!("view.incident_history.evidence.recovery").into(),
            capture: proof.capture().clone(),
            reference: proof.observation().cloned(),
            availability: availability.clone().into(),
        });
    }
    for stage in episode.source_reads.iter() {
        if let Some(reuse) = episode.source_read_context_reuse(&stage.focus)
            && let Some((label, _)) = reuse.question.history_reuse()
        {
            evidence.push(link(label, reuse.reference, &availability));
        }
    }
    for capture in episode.source_read_captures() {
        evidence.push(IncidentHistoryEvidence {
            label: message!("view.incident_history.evidence.followup").into(),
            capture: capture.clone(),
            reference: None,
            availability: availability.clone().into(),
        });
    }
    if let Some(report) = &episode.report {
        evidence.push(link(message!("view.incident_history.evidence.analysis"), report.evidence(), &availability));
    }
    if let Some(event) = &revision.investigation
        && let DiagnosticInvestigationOutcome::Captured { capture } = &event.outcome
    {
        evidence.push(IncidentHistoryEvidence {
            label: message!("view.incident_history.evidence.attempt").into(),
            capture: capture.clone(),
            reference: None,
            availability: availability.clone().into(),
        });
    }
    evidence
}
fn recorded_reasons(revision: &DiagnosticRevision, predecessor_selected: bool) -> Vec<Message> {
    let episode = &revision.episode;
    let mut reasons = episode.signal.recorded_details();
    if let Some(trigger) = episode.signal.replication_pressure() {
        reasons.push(message!("incident.trend.sustained"));
        if let Some(DiagnosticRecoveryProof::ReplicationGaugeReturned { observed_at, point, .. }) = &episode.recovery {
            reasons.push(message!(
                "incident.trend.recovered",
                at = MessageValue::Timestamp(observed_at.to_string()),
                value = trigger.gauge.typed_value(point.value.get())
            ));
        }
    }
    if let Some(issue) = &episode.issue {
        reasons.push(issue_message(issue));
    }
    if !predecessor_selected {
        reasons.push(message!("view.incident_history.limit.predecessor"));
    }
    for stage in episode.source_reads.iter() {
        if let Some(reuse) = episode.source_read_context_reuse(&stage.focus)
            && let Some((_, details)) = reuse.question.history_reuse()
        {
            reasons.extend(details);
            continue;
        }
        reasons.push(message!(
            "view.incident_history.source_stage",
            state = MessageValue::keyword(match &stage.state {
                SourceReadStageState::Pending => "pending",
                SourceReadStageState::Deferred { .. } => "deferred",
                SourceReadStageState::Collecting => "collecting",
                SourceReadStageState::Captured { .. } => "captured",
                SourceReadStageState::Answered { .. } => "answered",
                SourceReadStageState::Recovered => "recovered",
                SourceReadStageState::Stopped { .. } => "stopped",
            })
        ));
        reasons.extend(stage.focus.question.recorded_prompt());
        stage.focus.question.append_history_prerequisite(&stage.focus.prerequisite, &mut reasons);
        if let SourceReadStageState::Answered { answer } = &stage.state {
            answer.append_history(&mut reasons);
        }
        match &stage.state {
            SourceReadStageState::Deferred { issue } | SourceReadStageState::Stopped { issue } => {
                reasons.push(issue_message(issue))
            }
            _ => (),
        }
    }
    if revision.investigation.is_none() && episode.investigation_event.is_some() {
        reasons.push(message!("view.incident_history.limit.prior_attempt"));
    }
    if let Some(event) = &revision.investigation {
        reasons.push(message!(
            "view.incident_history.investigation",
            outcome = MessageValue::keyword(match &event.outcome {
                DiagnosticInvestigationOutcome::Admitted => "admitted",
                DiagnosticInvestigationOutcome::Stopped { .. } => "stopped",
                DiagnosticInvestigationOutcome::Captured { .. } => "captured",
            }),
            settlement = MessageValue::keyword(match event.source_work {
                SourceWorkState::NotStarted => "not-started",
                SourceWorkState::Active => "active",
                SourceWorkState::Quiescent => "quiescent",
                SourceWorkState::Unconfirmed => "unconfirmed",
            })
        ));
        if let DiagnosticInvestigationOutcome::Stopped { issue } = &event.outcome {
            reasons.push(issue_message(issue));
        }
    }
    if episode.report.is_some() {
        reasons.push(message!("view.incident_history.analysis_retained"));
    }
    reasons
}
fn link(label: Message, reference: &DiagnosticEvidenceRef, availability: &Message) -> IncidentHistoryEvidence {
    IncidentHistoryEvidence {
        label: label.into(),
        capture: reference.capture_ref(),
        reference: Some(reference.clone()),
        availability: availability.clone().into(),
    }
}
// Names the controller's existing typed question, without reinterpreting a native wait or attributing a cause.
fn question_label(signal: &DiagnosticSignal) -> Message {
    let kind = match signal {
        DiagnosticSignal::OriginalObservation { condition, .. } => return condition.investigation_label(),
        DiagnosticSignal::Mssql(MssqlDiagnosticSignal::WorkerStarvation { .. }) => {
            return message!("view.worker_starvation.question");
        }
        DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. } => "long-running",
        DiagnosticSignal::Activity { condition: ActivityCondition::Blocked, .. } => "blocked",
        DiagnosticSignal::Activity { condition: ActivityCondition::IdleBlocker, .. } => "idle-blocker",
        DiagnosticSignal::LockWait { .. } => "lock",
        DiagnosticSignal::Mssql(MssqlDiagnosticSignal::RequestMemory { .. }) => "memory",
        DiagnosticSignal::ClientResultOutput { .. } => return message!("view.output_grant_retention.title"),
        DiagnosticSignal::Mssql(MssqlDiagnosticSignal::CompilationAdmission { .. }) => "compilation",
        DiagnosticSignal::Mssql(MssqlDiagnosticSignal::LogRateGovernance { .. }) => "log",
        DiagnosticSignal::Postgres(PostgresDiagnosticSignal::TransactionMetadataWait { .. }) => {
            return message!("view.transaction_metadata.title");
        }
        DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageWait { .. }) => "page",
        DiagnosticSignal::Mssql(MssqlDiagnosticSignal::PageTaskWait { .. }) => "task-page",
    };
    message!("view.incident_history.condition", kind = MessageValue::keyword(kind))
}
fn lifecycle(value: DiagnosticLifecycle) -> &'static str {
    match value {
        DiagnosticLifecycle::Active => "active",
        DiagnosticLifecycle::Uncertain => "uncertain",
        DiagnosticLifecycle::Resolved => "resolved",
    }
}
fn analysis(value: DiagnosticAnalysisStatus) -> &'static str {
    match value {
        DiagnosticAnalysisStatus::Pending => "pending",
        DiagnosticAnalysisStatus::Deferred => "deferred",
        DiagnosticAnalysisStatus::Collecting => "collecting",
        DiagnosticAnalysisStatus::Partial => "partial",
        DiagnosticAnalysisStatus::Analyzed => "analyzed",
        DiagnosticAnalysisStatus::Unresolved => "unresolved",
    }
}
fn issue_message(issue: &DiagnosticAnalysisIssue) -> Message {
    let reason = match issue {
        DiagnosticAnalysisIssue::CostUnqualified => "cost",
        DiagnosticAnalysisIssue::PolicyChanged => "policy",
        DiagnosticAnalysisIssue::MissingNativeIdentity => "identity",
        DiagnosticAnalysisIssue::NativeContextGone => "gone",
        DiagnosticAnalysisIssue::SourceChanged => "changed",
        DiagnosticAnalysisIssue::SourceUnavailable {
            code: Some(culprit_model::error::ErrorCode::PermissionDenied),
            ..
        } => "denied",
        DiagnosticAnalysisIssue::SourceUnavailable { .. } => "source",
        DiagnosticAnalysisIssue::BudgetExhausted => "budget",
        DiagnosticAnalysisIssue::Unsupported => "unsupported",
        DiagnosticAnalysisIssue::EvidenceUnavailable => "evidence",
        DiagnosticAnalysisIssue::Interrupted => "interrupted",
        DiagnosticAnalysisIssue::Capacity => "capacity",
    };
    message!("view.incident_history.issue", reason = MessageValue::keyword(reason))
}
fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
pub(crate) mod tests;
