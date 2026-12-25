//! Compose the explanations supplied by the selected owners. A follow-up may add
//! historical context, but cannot confer causality or claim a different original.
use super::{
    CachedStatementEvidence, DerivedDiagnosisDescription, DerivedIncident, DerivedIncidentQuery, DerivedParticipants,
    messages::DerivedIncidentMessages,
};
use crate::{
    IncidentDatabaseSelector,
    reports::incident_history_report::{IncidentHistoryEntry, IncidentHistoryEvidence},
    synthesis_output_budget::incident_queries::{attribution, limit_details},
};
use culprit_model::{
    Result, TelemetryInterval,
    derived_diagnosis::DerivedAttributionStatus,
    error_detail::DeliveryProblem,
    i18n::{Message, ReportText},
    message,
};

pub struct IncidentExplanation<Q> {
    pub victim_summary: Option<Message>,
    pub mechanism: Option<Message>,
    pub action: Option<Message>,
    pub verify: Option<Message>,
    pub affected: Vec<Q>,
    pub candidates: Vec<Q>,
    pub culprits: Vec<Q>,
    pub limitations: Vec<Message>,
    pub context_evidence: Vec<IncidentHistoryEvidence>,
    /// Who took part and who waited for whom, as one read showed it.
    pub participants: DerivedParticipants,
}

impl<Q> Default for IncidentExplanation<Q> {
    fn default() -> Self {
        Self {
            victim_summary: None,
            mechanism: None,
            action: None,
            verify: None,
            affected: Vec::new(),
            candidates: Vec::new(),
            culprits: Vec::new(),
            limitations: Vec::new(),
            context_evidence: Vec::new(),
            participants: DerivedParticipants::default(),
        }
    }
}

impl<Q> IncidentExplanation<Q> {
    /// Bind an owner's qualified participants to original receipts, preserving
    /// order, separate roles and every word of the original explanation.
    pub fn try_map_queries<T>(self, mut bind: impl FnMut(Q) -> Result<T>) -> Result<IncidentExplanation<T>> {
        Ok(IncidentExplanation {
            victim_summary: self.victim_summary,
            mechanism: self.mechanism,
            action: self.action,
            verify: self.verify,
            affected: self.affected.into_iter().map(&mut bind).collect::<Result<_>>()?,
            candidates: self.candidates.into_iter().map(&mut bind).collect::<Result<_>>()?,
            culprits: self.culprits.into_iter().map(bind).collect::<Result<_>>()?,
            limitations: self.limitations,
            context_evidence: self.context_evidence,
            participants: self.participants,
        })
    }

    pub fn merge_followup(&mut self, followup: Self) {
        append_paragraph(&mut self.victim_summary, followup.victim_summary);
        append_paragraph(&mut self.mechanism, followup.mechanism);
        append_paragraph(&mut self.action, followup.action);
        append_paragraph(&mut self.verify, followup.verify);
        self.affected.extend(followup.affected);
        self.candidates.extend(followup.candidates);
        self.culprits.extend(followup.culprits);
        self.limitations.extend(followup.limitations);
        self.context_evidence.extend(followup.context_evidence);
    }

    pub fn attribution_status(&self) -> DerivedAttributionStatus {
        attribution(&self.culprits, &self.candidates)
    }

    pub fn words(explanation: &ReportText, action: &ReportText, verify: &ReportText) -> Self {
        Self::from_messages(explanation.message(), action.message(), verify.message())
    }

    pub fn with_victim(
        summary: &ReportText,
        explanation: &ReportText,
        action: &ReportText,
        verify: &ReportText,
    ) -> Self {
        Self { victim_summary: Some(summary.message()), ..Self::words(explanation, action, verify) }
    }

    pub fn from_messages(explanation: Message, action: Message, verify: Message) -> Self {
        Self { mechanism: Some(explanation), action: Some(action), verify: Some(verify), ..Self::default() }
    }

    /// Keep a contextual row and its capture inseparable on the published explanation.
    pub fn cite(&mut self, reference: crate::DiagnosticEvidenceRef, label: Message, availability: Message) {
        self.context_evidence.push(IncidentHistoryEvidence {
            label: label.into(),
            capture: reference.capture_ref(),
            reference: Some(reference),
            availability: availability.into(),
        });
    }

    pub fn append_mechanism_message(&mut self, message: Message) {
        append_paragraph(&mut self.mechanism, Some(message));
    }

    pub fn append_action_message(&mut self, message: Message) {
        append_paragraph(&mut self.action, Some(message));
    }

    pub fn add_limitation(&mut self, message: Message) {
        if !self.limitations.contains(&message) {
            self.limitations.push(message);
        }
    }

    pub fn add_limits(&mut self, limits: Vec<ReportText>) {
        self.limitations.extend(limits.into_iter().map(ReportText::into_message));
    }
}

fn append_paragraph(existing: &mut Option<Message>, additional: Option<Message>) {
    let Some(additional) = additional else { return };
    *existing = Some(match existing.take() {
        Some(current) => Message::append_section(current, additional),
        None => additional,
    });
}

/// A single, bounded population. Attribution and wording are derived only after
/// the complete native detail has been checked and the final roles are known.
impl<Session: serde::Serialize + Clone, Cached: CachedStatementEvidence>
    IncidentExplanation<DerivedIncidentQuery<Session, Cached>>
{
    pub fn finish(
        mut self,
        mut entry: IncidentHistoryEntry,
        mut affected: Vec<DerivedIncidentQuery<Session, Cached>>,
        description: &DerivedDiagnosisDescription,
        database: Option<IncidentDatabaseSelector>,
        original_interval: Option<TelemetryInterval>,
    ) -> Result<DerivedIncident<Session, Cached>> {
        let revision_reference = entry.original.clone().ok_or_else(|| DeliveryProblem::Integrity.error())?;
        affected.append(&mut self.affected);
        if let Some(reason) = limit_details(&mut affected, &mut self.culprits, &mut self.candidates)? {
            self.add_limitation(reason);
        }
        let attribution_status = self.attribution_status();
        let context = description.context_issues.iter().map(|issue| issue.message());
        for reason in context.chain(self.limitations) {
            if !entry.reasons.iter().any(|existing| existing.source() == Some(&reason)) {
                entry.reasons.push(reason.into());
            }
        }
        for evidence in self.context_evidence {
            description.append_context(&mut entry, evidence)?;
        }
        let messages = DerivedIncidentMessages::for_entry(
            &entry,
            self.victim_summary,
            self.mechanism,
            self.action,
            self.verify.unwrap_or_else(|| message!("view.synthesis.verify")),
        );
        let caller = match affected.as_slice() {
            [only] => only.caller.clone(),
            _ => None,
        };
        Ok(DerivedIncident {
            analysis_id: description.analysis_id.clone(),
            database,
            display: description.display.clone(),
            revision_reference,
            victim_summary: messages.victim_summary.render(),
            original_interval,
            affected_queries: affected,
            culprit_queries: self.culprits,
            attribution_status,
            candidate_queries: self.candidates,
            participants: self.participants,
            mechanism: messages.mechanism.as_ref().map(Message::render),
            developer_action: messages.developer_action.render(),
            verification: messages.verification.render(),
            caller,
            entry,
            messages,
        })
    }
}

impl DerivedDiagnosisDescription {
    /// Historical links are part of the controller's original, including repeated
    /// observations in distinct roles. Only new context needs a selected input.
    pub fn matches_history_links(
        &self,
        saved: &[IncidentHistoryEvidence],
        recorded: &[IncidentHistoryEvidence],
    ) -> bool {
        let Some((history, additions)) = saved.split_at_checked(recorded.len()) else { return false };
        if !history
            .iter()
            .zip(recorded)
            .all(|(stored, expected)| stored.capture == expected.capture && stored.reference == expected.reference)
        {
            return false;
        }
        let mut seen: std::collections::HashSet<_> = history.iter().filter_map(|row| row.reference.as_ref()).collect();
        additions.iter().all(|row| self.selected_context(row).is_some_and(|reference| seen.insert(reference)))
    }

    fn selected_context<'a>(&self, evidence: &'a IncidentHistoryEvidence) -> Option<&'a crate::DiagnosticEvidenceRef> {
        evidence.reference.as_ref().filter(|reference| evidence.is_valid() && self.contains_capture_for(reference))
    }

    fn append_context(&self, entry: &mut IncidentHistoryEntry, evidence: IncidentHistoryEvidence) -> Result<()> {
        let Some(reference) = self.selected_context(&evidence) else {
            return Err(culprit_model::locate_error!(DeliveryProblem::Integrity.error()));
        };
        if !entry.evidence.iter().any(|before| before.reference.as_ref() == Some(reference)) {
            entry.evidence.push(evidence);
        }
        Ok(())
    }
}
