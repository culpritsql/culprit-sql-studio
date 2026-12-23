//! Render recorded controller history without replaying native decisions or reopening originals.
use culprit_model::coverage::SourceState;
use culprit_model::error_detail::DeliveryProblem;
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
use culprit_protocol::{
    DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle, NativeRecordIdentity,
    SourceWorkState,
    collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity},
    diagnostic_revision::{DiagnosticInvestigationOutcome, DiagnosticRevision, FocusIntent, RevisionEpisode},
    source_observation::DIAGNOSTICS_SOURCE,
    source_read::SourceReadStageState,
};

/// Native signals and follow-up answers are already settled. Their owner supplies
/// only the historical words and links visible to this read-only report.
pub trait ReportedEpisode: RevisionEpisode<Intent: PartialEq> {
    fn native_links(&self) -> NativeLinks<'_>;
    fn native_guidance(&self) -> Guidance;
}

pub struct NativeLinks<'a> {
    pub counter_baseline: Option<&'a DiagnosticEvidenceRef>,
    pub replication: Option<(&'a DiagnosticEvidenceRef, &'a DiagnosticEvidenceRef)>,
    pub reused: Vec<(Message, &'a DiagnosticEvidenceRef)>,
    pub followups: Vec<&'a DiagnosticCaptureRef>,
}

pub struct Guidance {
    pub condition: Message,
    pub next_step: Option<Message>,
    pub signal_reasons: Vec<Message>,
    pub read_reasons: Vec<Message>,
}

impl Guidance {
    pub fn record_stage<Answer>(&mut self, state: &SourceReadStageState<Answer>, details: Vec<Message>) {
        let reasons = &mut self.read_reasons;
        reasons.push(message!(
            "view.incident_history.source_stage",
            state = MessageValue::keyword(match state {
                SourceReadStageState::Pending => "pending",
                SourceReadStageState::Deferred { .. } => "deferred",
                SourceReadStageState::Collecting => "collecting",
                SourceReadStageState::Captured { .. } => "captured",
                SourceReadStageState::Answered { .. } => "answered",
                SourceReadStageState::Recovered => "recovered",
                SourceReadStageState::Stopped { .. } => "stopped",
            })
        ));

        reasons.extend(details);
        if let SourceReadStageState::Deferred { issue } | SourceReadStageState::Stopped { issue } = state {
            reasons.push(issue_message(issue));
        }
    }
}

/// Authenticated callers supply the receipt for this exact revision body. Imported rows deliberately have none.
#[derive(PartialEq)]
pub struct HistoryRevision<'a, E: ReportedEpisode> {
    pub revision: &'a DiagnosticRevision<E, E::Intent>,
    pub original: Option<&'a DiagnosticEvidenceRef>,
}

impl<E: ReportedEpisode> HistoryRevision<'_, E> {
    fn valid_for(&self, provenance: IncidentHistoryProvenance) -> bool {
        self.revision.is_valid() && receipt_matches(self, provenance)
    }

    /// A sparse read authenticates the controller fields available in this row.
    /// Predecessor selection and translated text belong to the separate report read.
    pub fn matches_recorded_entry(
        &self,
        entry: &IncidentHistoryEntry,
        description: &DerivedDiagnosisDescription,
    ) -> Result<bool> {
        let Some(reference) = self.original else { return Ok(false) };
        if !self.valid_for(IncidentHistoryProvenance::AuthenticatedCapture) {
            return Ok(false);
        }
        let revision = self.revision;
        let episode = revision.episode.history();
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
            && intent.map(|intent| intent.recorded_recipe().0) == entry.followup_recipe.as_deref()
            && intent.map(|intent| intent.recorded_recipe().1) == entry.followup_recipe_version
            && description.matches_history_links(
                &entry.evidence,
                &evidence_links(revision, IncidentHistoryProvenance::AuthenticatedCapture),
            ))
    }
}

pub fn explain<E: ReportedEpisode>(
    selected: &[HistoryRevision<'_, E>],
    provenance: IncidentHistoryProvenance,
    read_complete: bool,
) -> Result<IncidentHistoryReport> {
    let revisions = selected.iter().map(|item| {
        let revision = item.revision;
        if !item.valid_for(provenance) {
            return Err(locate_error!(invalid()));
        }
        let episode = revision.episode.history();
        Ok(Revision {
            controller: revision.controller_version,
            episode: &episode.id,
            number: episode.revision,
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

fn receipt_matches<E: ReportedEpisode>(item: &HistoryRevision<'_, E>, provenance: IncidentHistoryProvenance) -> bool {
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

fn entry<E: ReportedEpisode>(
    item: &HistoryRevision<'_, E>,
    provenance: IncidentHistoryProvenance,
    predecessor_selected: bool,
) -> Result<IncidentHistoryEntry> {
    let revision = item.revision;
    let episode = revision.episode.history();
    let evidence = evidence_links(revision, provenance);
    let Guidance { condition, next_step, signal_reasons, read_reasons } = revision.episode.native_guidance();
    let reasons = recorded_reasons(revision, signal_reasons, read_reasons, predecessor_selected);
    Ok(IncidentHistoryEntry {
        controller_version: revision.controller_version,
        revision_id: revision.id.clone(),
        episode_id: episode.id.to_owned(),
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
            condition = condition,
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
        followup_recipe: revision.investigation.as_ref().map(|event| event.intent.recorded_recipe().0.to_owned()),
        followup_recipe_version: revision.investigation.as_ref().map(|event| event.intent.recorded_recipe().1),
        issue: episode.issue.clone(),
        reasons: reasons.into_iter().map(ReportText::from).collect(),
        next_step: next_step
            .unwrap_or_else(|| match episode.analysis {
                DiagnosticAnalysisStatus::Analyzed => message!("view.incident_history.next.analyzed"),
                DiagnosticAnalysisStatus::Recorded => message!("view.incident_history.next.recorded"),
                _ => message!("view.incident_history.next.incomplete"),
            })
            .into(),
    })
}

fn evidence_links<E: ReportedEpisode>(
    revision: &DiagnosticRevision<E, E::Intent>,
    provenance: IncidentHistoryProvenance,
) -> Vec<IncidentHistoryEvidence> {
    let episode = revision.episode.history();
    let availability = match provenance {
        IncidentHistoryProvenance::AuthenticatedCapture => message!("view.incident_history.evidence.referenced"),
        IncidentHistoryProvenance::ImportedArtifact => message!("view.incident_history.evidence.unverified"),
    };
    let mut evidence = vec![
        link(message!("view.incident_history.evidence.first"), &episode.first, &availability),
        link(message!("view.incident_history.evidence.latest"), &episode.latest, &availability),
    ];
    let native = revision.episode.native_links();
    if let Some(baseline) = native.counter_baseline {
        evidence.push(link(message!("incident.trend.evidence.baseline"), baseline, &availability));
    }
    if let Some((before, after)) = native.replication {
        evidence.push(link(message!("incident.trend.evidence.baseline"), before, &availability));
        evidence.push(link(message!("incident.trend.evidence.increase"), after, &availability));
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
    for (label, reference) in native.reused {
        evidence.push(link(label, reference, &availability));
    }
    for capture in native.followups {
        evidence.push(IncidentHistoryEvidence {
            label: message!("view.incident_history.evidence.followup").into(),
            capture: capture.clone(),
            reference: None,
            availability: availability.clone().into(),
        });
    }
    if let Some(report) = episode.report_evidence() {
        evidence.push(link(message!("view.incident_history.evidence.analysis"), report, &availability));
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
fn recorded_reasons<E: ReportedEpisode>(
    revision: &DiagnosticRevision<E, E::Intent>,
    mut reasons: Vec<Message>,
    read_reasons: Vec<Message>,
    predecessor_selected: bool,
) -> Vec<Message> {
    let episode = revision.episode.history();
    if let Some(issue) = &episode.issue {
        reasons.push(issue_message(issue));
    }
    if !predecessor_selected {
        reasons.push(message!("view.incident_history.limit.predecessor"));
    }
    reasons.extend(read_reasons);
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
        DiagnosticAnalysisStatus::Recorded => "recorded",
        DiagnosticAnalysisStatus::Unresolved => "unresolved",
    }
}
fn issue_message(issue: &DiagnosticAnalysisIssue) -> Message {
    let reason = match issue {
        DiagnosticAnalysisIssue::Queued => "queued",
        DiagnosticAnalysisIssue::CostUnqualified => "cost",
        DiagnosticAnalysisIssue::PolicyChanged => "policy",
        DiagnosticAnalysisIssue::MissingNativeIdentity { part } => match part {
            MissingIdentity::Epoch => "identity-epoch",
            MissingIdentity::Member => "identity-member",
            MissingIdentity::Role => "identity-role",
            MissingIdentity::Original => "identity-original",
            MissingIdentity::Session => "identity-session",
            MissingIdentity::Database => "identity-database",
            MissingIdentity::Statement => "identity-statement",
            MissingIdentity::Wait => "identity-wait",
            MissingIdentity::Holder => "identity-holder",
        },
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
mod tests {
    use super::*;

    #[test]
    fn every_missing_part_of_an_identity_has_its_own_sentence() {
        let sentences = [
            (MissingIdentity::Epoch, "The start time of the server was not recorded."),
            (MissingIdentity::Member, "The server that answered could not be identified."),
            (MissingIdentity::Role, "It was not recorded whether the database was writable or a readable copy."),
            (MissingIdentity::Original, "The saved session row that this question needs was missing."),
            (MissingIdentity::Session, "The session could not be told apart from a later one with the same ID."),
            (MissingIdentity::Database, "The request could not be tied to this database."),
            (MissingIdentity::Statement, "No active statement was recorded for the request."),
            (MissingIdentity::Wait, "The wait that this question is about was not recorded."),
            (MissingIdentity::Holder, "The request that held the page could not be identified."),
        ];
        for (part, sentence) in sentences {
            assert_eq!(issue_message(&DiagnosticAnalysisIssue::MissingNativeIdentity { part }).render(), sentence);
        }
    }

    #[test]
    fn a_question_that_waits_for_its_turn_does_not_read_as_missing_evidence() {
        assert_eq!(issue_message(&DiagnosticAnalysisIssue::Queued).render(), "The follow-up is waiting for its turn.");
        assert_eq!(
            issue_message(&DiagnosticAnalysisIssue::EvidenceUnavailable).render(),
            "Required original evidence was unavailable."
        );
    }
}
