//! Render recorded controller history without replaying native decisions or reopening originals.
use crate::following;
use culprit_model::coverage::SourceState;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{Result, UtcInstant, format, locate_error, t};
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
    CollectionStop, DiagnosticAnalysisStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle,
    NativeRecordIdentity, SourceWorkState,
    collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity},
    diagnostic_revision::{
        DiagnosticInvestigationOutcome, DiagnosticRevision, EpisodeHistory, FocusIntent, PublishedRevision,
        RevisionEpisode, RevisionReport, RevisionSignal,
    },
    diagnostic_scope::DiagnosticSource,
    source_observation::DIAGNOSTICS_SOURCE,
    source_read::{ReadFocus, SourceReadStage, SourceReadStageState},
};

/// Native signals and follow-up answers are already settled. Their owner supplies
/// only the historical words and links visible to this read-only report.
pub trait ReportedEpisode: RevisionEpisode<Intent: PartialEq> {
    fn native_links(&self) -> NativeLinks<'_>;
    fn native_guidance(&self) -> Guidance;
    /// What it means if the server no longer lists what the incident is about. Empty if its engine has nothing to say.
    fn unlisted(&self) -> Vec<Message>;
    /// What the login needs before the source answers this question. A source read says it at its own stage instead.
    fn missing_right(question: &Self::Intent) -> Option<Message>;
}

pub struct NativeLinks<'a> {
    /// What counters were compared with: when it began, when it was last seen, and when it was over.
    pub baselines: Vec<&'a DiagnosticEvidenceRef>,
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
    pub fn record_stage<Focus: ReadFocus<Answer>, Answer>(
        &mut self,
        stage: &SourceReadStage<Focus, Answer>,
        details: Vec<Message>,
    ) {
        let reasons = &mut self.read_reasons;
        reasons.push(message!(
            "view.incident_history.source_stage",
            state = MessageValue::keyword(match &stage.state {
                SourceReadStageState::Pending
                | SourceReadStageState::Deferred { .. }
                | SourceReadStageState::Refused { .. }
                | SourceReadStageState::Collecting => "open",
                SourceReadStageState::Answered { .. } => "answered",
                SourceReadStageState::Recovered => "recovered",
                SourceReadStageState::Stopped { .. } => "stopped",
            })
        ));

        reasons.extend(details);
        reasons.extend(stage.reason().map(issue_message));
    }
}

/// What binds a saved analysis to the revision that it explains. The public copy of the revision has all of it, so nobody
/// has to open the private original for it. A sparse read shows these fields of its row. Predecessor selection and
/// translated text belong to the separate report read.
pub fn matches_recorded_entry<Source: DiagnosticSource, Signal, Report, Question, Selector>(
    revision: &PublishedRevision<Source, Signal, Report, Question, Selector>,
    original: &DiagnosticEvidenceRef,
    native: NativeLinks<'_>,
    entry: &IncidentHistoryEntry,
    description: &DerivedDiagnosisDescription,
) -> Result<bool>
where
    Signal: RevisionSignal,
    Report: RevisionReport<Signal>,
{
    if !names_revision(original, &revision.id) || revision.referenced_evidence().is_err() {
        return Ok(false);
    }
    let episode = &revision.episode;
    let investigation = revision.investigation.as_deref();
    let attempt = investigation.and_then(|event| event.outcome.captured());
    let links = evidence_links(episode, native, attempt, IncidentHistoryProvenance::AuthenticatedCapture);
    Ok(entry.original.as_ref() == Some(original)
        && revision.controller_version == entry.controller_version
        && revision.id == entry.revision_id
        && episode.id == entry.episode_id
        && episode.scope.target.telemetry_id()? == entry.target_id
        && episode.scope.target.measurement_scope() == entry.target_scope
        && episode.signal.trouble_of() == entry.trouble_of
        && episode.scope.key()? == entry.scope_id
        && episode.scope.source == entry.source
        && episode.scope.measurement_scope == entry.scope
        && episode.revision == entry.revision
        && episode.told_before() == entry.previous_revision
        && episode.lifecycle == entry.lifecycle
        && episode.analysis == entry.analysis
        && episode.issue == entry.issue
        && episode.moments == entry.moments
        && episode.seen() == [entry.first_seen_at.clone(), entry.last_seen_at.clone()]
        && episode.goes_on_in == entry.goes_on_in
        && revision.analyzed_at == entry.recorded_at
        && revision.inputs.len() == entry.input_references as usize
        && investigation.map(|event| event.lineage.recipe_id.as_str()) == entry.followup_recipe.as_deref()
        && investigation.map(|event| event.lineage.recipe_version) == entry.followup_recipe_version
        && description.matches_history_links(&entry.evidence, &links))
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
            previous: episode.told_before(),
            value: item,
        })
    });
    let entries = ordered(revisions)?
        .map(|(item, predecessor_selected)| entry(item, provenance, predecessor_selected))
        .collect::<Result<Vec<_>>>()?;
    Ok(report(entries, provenance, read_complete))
}

/// The history of the revisions that an archive shows. The collector saved the words with its analysis of each, and every
/// analysis repeats what still holds. Here a revision has only its news. Its incident keeps the whole list.
pub fn recorded<'a>(
    saved: impl ExactSizeIterator<Item = &'a IncidentHistoryEntry>,
    provenance: IncidentHistoryProvenance,
    read_complete: bool,
) -> Result<IncidentHistoryReport> {
    let revisions = saved.map(|entry| {
        Ok(Revision {
            controller: entry.controller_version,
            episode: &entry.episode_id,
            number: entry.revision,
            previous: entry.previous_revision,
            value: entry,
        })
    });
    let mut before: Option<&IncidentHistoryEntry> = None;
    let mut is_shortened = false;
    let entries = ordered(revisions)?.map(|(saved, predecessor_selected)| {
        let mut entry = saved.clone();
        if let Some(before) = before.replace(saved).filter(|before| follows(saved, before)) {
            entry.reasons.retain(|reason| !before.reasons.contains(reason));
            is_shortened |= entry.reasons.len() < saved.reasons.len();
        }
        if entry.predecessor_selected != predecessor_selected {
            entry.predecessor_selected = predecessor_selected;
            let not_here = ReportText::from(without_predecessor());
            entry.reasons.retain(|reason| *reason != not_here);
            entry.reasons.extend((!predecessor_selected).then_some(not_here));
        }
        entry
    });
    let entries = entries.collect();
    let mut history = report(entries, provenance, read_complete);
    history.limitations.extend(is_shortened.then(|| t!("view.incident_history.limit.repeated")));
    Ok(history)
}

fn follows(entry: &IncidentHistoryEntry, before: &IncidentHistoryEntry) -> bool {
    entry.previous_revision == Some(before.revision)
        && entry.episode_id == before.episode_id
        && entry.controller_version == before.controller_version
}

fn without_predecessor() -> Message {
    message!("view.incident_history.limit.predecessor")
}

fn report(
    entries: Vec<IncidentHistoryEntry>,
    provenance: IncidentHistoryProvenance,
    read_complete: bool,
) -> IncidentHistoryReport {
    let mut limitations = vec![
        t!("view.incident_history.limit.selection"),
        t!("view.incident_history.limit.groups"),
        t!("view.incident_history.limit.clocks"),
        t!("view.incident_history.limit.references"),
        t!("view.incident_history.limit.actions"),
    ];
    limitations.push(match provenance {
        IncidentHistoryProvenance::AuthenticatedCapture => t!("view.incident_history.limit.authenticated"),
        IncidentHistoryProvenance::PublishedRow => t!("view.incident_history.limit.published"),
        IncidentHistoryProvenance::ImportedArtifact => t!("view.incident_history.limit.imported"),
    });
    if !read_complete {
        limitations.push(t!("view.incident_history.limit.partial"));
    }
    let source_state = match provenance {
        IncidentHistoryProvenance::AuthenticatedCapture | IncidentHistoryProvenance::PublishedRow => {
            Some(if read_complete { SourceState::Collected } else { SourceState::Partial })
        }
        IncidentHistoryProvenance::ImportedArtifact => None,
    };
    IncidentHistoryReport {
        provenance,
        selected_read_complete: read_complete,
        source_state,
        source_reason: None,
        title: t!("view.incident_history.title"),
        summary: t!("view.incident_history.summary", count = format::digits(entries.len().to_string())),
        limitations,
        entries,
    }
}

/// The receipt has to name this very revision in the collector's own source.
fn names_revision(original: &DiagnosticEvidenceRef, revision_id: &str) -> bool {
    original.is_valid()
        && matches!(&original.native_key, NativeRecordIdentity::Operational { source, key }
            if source == DIAGNOSTICS_SOURCE && key == revision_id)
}

fn receipt_matches<E: ReportedEpisode>(item: &HistoryRevision<'_, E>, provenance: IncidentHistoryProvenance) -> bool {
    match (provenance, item.original) {
        (IncidentHistoryProvenance::ImportedArtifact, None) => true,
        (IncidentHistoryProvenance::AuthenticatedCapture, Some(reference)) => {
            names_revision(reference, &item.revision.id)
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
    let attempt = revision.investigation.as_ref().and_then(|event| event.outcome.captured());
    let evidence = evidence_links(episode, revision.episode.native_links(), attempt, provenance);
    let Guidance { condition, next_step, signal_reasons, read_reasons } = revision.episode.native_guidance();
    let reasons = recorded_reasons(revision, signal_reasons, read_reasons, predecessor_selected);
    let [first_seen_at, last_seen_at] = episode.seen();
    Ok(IncidentHistoryEntry {
        controller_version: revision.controller_version,
        revision_id: revision.id.clone(),
        episode_id: episode.id.to_owned(),
        target_id: episode.scope.target.telemetry_id()?,
        target_scope: episode.scope.target.measurement_scope(),
        trouble_of: episode.signal.trouble_of(),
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
        previous_revision: episode.told_before(),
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
        moments: episode.moments.clone(),
        first_seen_at,
        last_seen_at,
        goes_on_in: episode.goes_on_in.clone(),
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

/// The same links for the original and for its public copy.
fn evidence_links<Source, Signal, Report: RevisionReport<Signal>, Stages>(
    episode: &EpisodeHistory<Source, Signal, Report, Stages>,
    native: NativeLinks<'_>,
    attempt: Option<&DiagnosticCaptureRef>,
    provenance: IncidentHistoryProvenance,
) -> Vec<IncidentHistoryEvidence> {
    let availability = match provenance {
        IncidentHistoryProvenance::AuthenticatedCapture | IncidentHistoryProvenance::PublishedRow => {
            message!("view.incident_history.evidence.referenced")
        }
        IncidentHistoryProvenance::ImportedArtifact => message!("view.incident_history.evidence.unverified"),
    };
    let mut evidence = vec![
        link(message!("view.incident_history.evidence.first"), &episode.first, &availability),
        link(message!("view.incident_history.evidence.latest"), &episode.latest, &availability),
    ];
    for (index, baseline) in native.baselines.iter().enumerate() {
        if !native.baselines[..index].contains(baseline) {
            evidence.push(link(message!("incident.trend.evidence.baseline"), baseline, &availability));
        }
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
    if let Some(capture) = attempt {
        evidence.push(IncidentHistoryEvidence {
            label: message!("view.incident_history.evidence.attempt").into(),
            capture: capture.clone(),
            reference: None,
            availability: availability.clone().into(),
        });
    }
    evidence
}
/// One read shows a trouble in more rows than its report lists.
pub fn shortened_list(listed: usize, more: u32) -> Message {
    let all = listed as u64 + u64::from(more);
    message!("view.incident_history.shortened_list", all = all, listed = listed)
}

/// Nobody read that the trouble was over. It lived in a process that is gone, and the new one started at this time.
pub fn ended_by_restart(at: &UtcInstant) -> Message {
    message!("view.incident_history.ended_by_restart", at = MessageValue::Timestamp(at.to_string()))
}

/// The same after a failover. Nobody knows when it happened, only that the other copy was in use at this time.
pub fn ended_by_takeover(first_read: &UtcInstant) -> Message {
    message!("view.incident_history.ended_by_takeover", at = MessageValue::Timestamp(first_read.to_string()))
}

fn recorded_reasons<E: ReportedEpisode>(
    revision: &DiagnosticRevision<E, E::Intent>,
    mut reasons: Vec<Message>,
    read_reasons: Vec<Message>,
    predecessor_selected: bool,
) -> Vec<Message> {
    let episode = revision.episode.history();
    reasons.extend(following::left_open(&revision.episode));
    if let Some(issue) = &episode.issue {
        reasons.push(issue_message(issue));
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
                DiagnosticInvestigationOutcome::Stopped { .. } | DiagnosticInvestigationOutcome::Refused { .. } => {
                    "stopped"
                }
                DiagnosticInvestigationOutcome::Captured { .. } => "captured",
            }),
            settlement = MessageValue::keyword(match event.source_work {
                SourceWorkState::NotStarted => "not-started",
                SourceWorkState::Active => "active",
                SourceWorkState::Quiescent => "quiescent",
                SourceWorkState::Unconfirmed => "unconfirmed",
            })
        ));
        match &event.outcome {
            DiagnosticInvestigationOutcome::Admitted => (),
            DiagnosticInvestigationOutcome::Captured { found, .. } => {
                reasons.extend(event.intent.finding(*found));
            }
            DiagnosticInvestigationOutcome::Stopped { issue } | DiagnosticInvestigationOutcome::Refused { issue } => {
                reasons.push(issue_message(issue));
                let right = issue.lacks_permission().then(|| E::missing_right(&event.intent)).flatten();
                reasons.extend(right.filter(|right| !reasons.contains(right)));
            }
        }
    }
    if episode.report.is_some() {
        reasons.push(message!("view.incident_history.analysis_retained"));
    }
    // It's the last one, because it isn't about the revision. A later read of the saved entry can know more.
    reasons.extend((!predecessor_selected).then(without_predecessor));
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
        DiagnosticLifecycle::NoLongerObserved => "no-longer-observed",
        DiagnosticLifecycle::NotFollowed => "not-followed",
        DiagnosticLifecycle::Happened => "happened",
    }
}
/// Its question may start to run right after this was written, and no other revision says so.
fn analysis(value: DiagnosticAnalysisStatus) -> &'static str {
    match value {
        DiagnosticAnalysisStatus::Pending
        | DiagnosticAnalysisStatus::Deferred
        | DiagnosticAnalysisStatus::Collecting => "open",
        DiagnosticAnalysisStatus::Partial => "partial",
        DiagnosticAnalysisStatus::Analyzed => "analyzed",
        DiagnosticAnalysisStatus::Recorded => "recorded",
        DiagnosticAnalysisStatus::Unresolved => "unresolved",
    }
}
pub(crate) fn issue_message(issue: &DiagnosticAnalysisIssue) -> Message {
    let reason = match issue {
        DiagnosticAnalysisIssue::Queued => "queued",
        DiagnosticAnalysisIssue::NoGapBetweenPolls => "no-gap",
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
        DiagnosticAnalysisIssue::Refused { refusal } => return refusal.message(),
        DiagnosticAnalysisIssue::PutOff { load } => {
            let measured = MessageValue::Message(Box::new(load.message()));
            // What the server itself reports, or didn't say, has no limit that a sample could be below.
            return match load.is_known() && load.limit.is_some() {
                true => message!("view.incident_history.put_off", load = measured),
                false => message!("view.incident_history.put_off.unknown", load = measured),
            };
        }
        DiagnosticAnalysisIssue::NotPlanned { rule } => {
            return message!("view.incident_history.not_planned", rule = rule.as_deref().unwrap_or("unknown"));
        }
        DiagnosticAnalysisIssue::GivenUp { rule, tries } => {
            return message!(
                "view.incident_history.given_up",
                rule = rule.as_str(),
                tries = MessageValue::Digits(tries.to_string())
            );
        }
        DiagnosticAnalysisIssue::PoolRests { since, databases: [first, second] } => {
            return message!(
                "view.incident_history.pool_rests",
                since = MessageValue::Timestamp(since.clone()),
                first = first.as_str(),
                second = second.as_str()
            );
        }
        DiagnosticAnalysisIssue::NativeContextGone => "gone",
        DiagnosticAnalysisIssue::OnlyStatements => "statements",
        DiagnosticAnalysisIssue::SourceChanged => "changed",
        DiagnosticAnalysisIssue::SourceUnavailable {
            code: Some(culprit_model::error::ErrorCode::PermissionDenied),
            ..
        } => "denied",
        DiagnosticAnalysisIssue::SourceUnavailable { stopped, .. } => match stopped {
            Some(CollectionStop::Pressure) => "busy",
            Some(CollectionStop::PressureUnavailable) => "load-unknown",
            Some(CollectionStop::CancellationUnconfirmed) => "cut-off",
            Some(CollectionStop::TimedOut) => "late",
            Some(CollectionStop::NoConnection) => "no-connection",
            _ => "source",
        },
        DiagnosticAnalysisIssue::BudgetExhausted => "budget",
        DiagnosticAnalysisIssue::Unsupported => "unsupported",
        DiagnosticAnalysisIssue::EvidenceUnavailable => "evidence",
        DiagnosticAnalysisIssue::ConnectionUnproven => "unproven",
        DiagnosticAnalysisIssue::NoRoute => "no-route",
        DiagnosticAnalysisIssue::AskedByAnother => "another",
        DiagnosticAnalysisIssue::Interrupted => "interrupted",
        DiagnosticAnalysisIssue::Capacity => "capacity",
    };
    message!("view.incident_history.issue", reason = MessageValue::keyword(reason))
}
fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
