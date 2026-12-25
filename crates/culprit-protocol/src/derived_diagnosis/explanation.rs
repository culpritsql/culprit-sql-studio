//! What one answer says of an incident: its words, its limits, and who and what took part. An engine makes one for each
//! read. `culprit-checks` puts the answers of one case together and decides what they amount to.
use super::{DerivedDiagnosisDescription, DerivedIncident, DerivedParticipants, messages::DerivedIncidentMessages};
use crate::{
    IncidentDatabaseSelector,
    reports::incident_history_report::{IncidentHistoryEntry, IncidentHistoryEvidence},
};
use culprit_model::{
    EngineId, Result, TelemetryInterval,
    derived_diagnosis::DerivedAttributionStatus,
    error_detail::DeliveryProblem,
    i18n::{Message, ReportText},
    message,
};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct IncidentExplanation {
    pub victim_summary: Option<Message>,
    pub mechanism: Option<Message>,
    pub action: Option<Message>,
    pub verify: Option<Message>,
    pub limitations: Vec<Message>,
    pub context_evidence: Vec<IncidentHistoryEvidence>,
    /// Who and what took part, and who waited for whom, as this answer shows it.
    pub participants: DerivedParticipants,
}

impl IncidentExplanation {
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

    /// The words of another report follow the ones that are here.
    pub fn append_words(&mut self, explanation: &ReportText, action: &ReportText, verify: &ReportText) {
        self.append_mechanism_message(explanation.message());
        self.append_action_message(action.message());
        self.append_verify_message(verify.message());
    }

    pub fn append_victim_message(&mut self, message: Message) {
        append_paragraph(&mut self.victim_summary, message);
    }

    pub fn append_mechanism_message(&mut self, message: Message) {
        append_paragraph(&mut self.mechanism, message);
    }

    pub fn append_action_message(&mut self, message: Message) {
        append_paragraph(&mut self.action, message);
    }

    pub fn append_verify_message(&mut self, message: Message) {
        append_paragraph(&mut self.verify, message);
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

fn append_paragraph(existing: &mut Option<Message>, additional: Message) {
    *existing = Some(match existing.take() {
        Some(current) => Message::append_section(current, additional),
        None => additional,
    });
}

impl IncidentExplanation {
    /// The incident as it is saved. The status is what the whole case amounts to, so it comes from where that is judged.
    pub fn finish(
        self,
        status: DerivedAttributionStatus,
        engine: EngineId,
        mut entry: IncidentHistoryEntry,
        description: &DerivedDiagnosisDescription,
        database: Option<IncidentDatabaseSelector>,
        original_interval: Option<TelemetryInterval>,
    ) -> Result<DerivedIncident> {
        let revision_reference = entry.original.clone().ok_or_else(|| DeliveryProblem::Integrity.error())?;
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
        Ok(DerivedIncident {
            analysis_id: description.analysis_id.clone(),
            engine,
            database,
            display: description.display.clone(),
            revision_reference,
            victim_summary: messages.victim_summary.render(),
            original_interval,
            participants: self.participants,
            attribution_status: status,
            mechanism: messages.mechanism.as_ref().map(Message::render),
            developer_action: messages.developer_action.render(),
            verification: messages.verification.render(),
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
