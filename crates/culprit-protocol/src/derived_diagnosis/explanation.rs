//! What one answer says of an incident: its words, its limits, and who and what took part. An engine makes one for each
//! read. `culprit-checks` puts the answers of one case together and decides what they amount to.
use super::{
    CaseVerdict, DerivedCase, DerivedClaim, DerivedDiagnosisDescription, DerivedIncident, DerivedParticipants,
    messages::DerivedIncidentMessages, responsibility::StatementEvidence,
};
use crate::{
    IncidentDatabaseSelector,
    reports::incident_history_report::{IncidentHistoryEntry, IncidentHistoryEvidence},
};
use culprit_model::{
    EngineId, LocalizedText, Result, TelemetryInterval,
    derived_diagnosis::DerivedClaimKind,
    error_detail::DeliveryProblem,
    i18n::{Message, ReportText},
    message,
    workload::share::RecordedShare,
};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct IncidentExplanation {
    pub victim_summary: Option<Message>,
    /// Whoever adds a sentence says what it may be used for.
    pub claims: Vec<(DerivedClaimKind, Message)>,
    pub action: Option<Message>,
    pub verify: Option<Message>,
    pub limitations: Vec<Message>,
    pub context_evidence: Vec<IncidentHistoryEvidence>,
    /// What the machines below the server had left when the incident began. It speaks for no cause.
    pub machines: Vec<Message>,
    /// Who and what took part, and who waited for whom, as this answer shows it.
    pub participants: DerivedParticipants,
    /// How much of all recorded work the statement of the case did, if somebody measured it.
    pub shares: Vec<RecordedShare>,
    /// The same over the last day.
    pub over_day: Vec<RecordedShare>,
    pub doubts: Vec<Doubt>,
}

/// A text of the answer that stands only as long as no statement is proven in this way. Whoever writes the text hands this
/// in with it: one answer alone can't know what the others of the same case prove.
#[derive(Clone, Debug, PartialEq)]
pub struct Doubt {
    pub text: Message,
    pub until: StatementEvidence,
    /// What is said in its place then.
    pub then: Option<Message>,
}

impl IncidentExplanation {
    pub fn words(kind: DerivedClaimKind, explanation: &ReportText, action: &ReportText, verify: &ReportText) -> Self {
        Self::from_messages(kind, explanation.message(), action.message(), verify.message())
    }

    pub fn from_messages(kind: DerivedClaimKind, explanation: Message, action: Message, verify: Message) -> Self {
        Self { claims: vec![(kind, explanation)], action: Some(action), verify: Some(verify), ..Self::default() }
    }

    pub fn with_victim(self, summary: &ReportText) -> Self {
        Self { victim_summary: Some(summary.message()), ..self }
    }

    /// What a saved incident says. A sentence that stands there only because nobody had a better one is left out.
    pub fn said_in(incident: &DerivedIncident) -> Self {
        let messages = &incident.messages;
        let said = |message: &Message, otherwise: &Message| (message != otherwise).then(|| message.clone());
        let claims = incident.case.claims.iter().filter_map(|claim| Some((claim.kind, claim.text.source()?.clone())));
        Self {
            victim_summary: said(&messages.victim_summary, &messages.title),
            claims: claims.collect(),
            action: said(&messages.developer_action, &messages.next_step),
            verify: said(&messages.verification, &any_verification()),
            limitations: incident.entry.reasons.iter().filter_map(|reason| reason.source().cloned()).collect(),
            participants: incident.case.participants.clone(),
            machines: incident.case.machines.iter().filter_map(|said| said.source().cloned()).collect(),
            ..Self::default()
        }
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
    pub fn append_words(
        &mut self,
        kind: DerivedClaimKind,
        explanation: &ReportText,
        action: &ReportText,
        verify: &ReportText,
    ) {
        self.claim(kind, explanation.message());
        self.append_action_message(action.message());
        self.append_verify_message(verify.message());
    }

    pub fn append_victim_message(&mut self, message: Message) {
        append_paragraph(&mut self.victim_summary, message);
    }

    pub fn claim(&mut self, kind: DerivedClaimKind, message: Message) {
        if !self.claims.contains(&(kind, message.clone())) {
            self.claims.push((kind, message));
        }
    }

    /// Without a kind, the sentence says only what isn't known.
    pub fn say(&mut self, kind: Option<DerivedClaimKind>, message: Message) {
        match kind {
            Some(kind) => self.claim(kind, message),
            None => self.add_limitation(message),
        }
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

    pub fn doubt(&mut self, text: Message, until: StatementEvidence, then: Option<Message>) {
        self.doubts.push(Doubt { text, until, then });
    }

    pub fn add_limits(&mut self, limits: Vec<ReportText>) {
        self.limitations.extend(limits.into_iter().map(ReportText::into_message));
    }
}

fn any_verification() -> Message {
    message!("view.synthesis.verify")
}

fn append_paragraph(existing: &mut Option<Message>, additional: Message) {
    *existing = Some(match existing.take() {
        Some(current) => Message::append_section(current, additional),
        None => additional,
    });
}

impl IncidentExplanation {
    /// The incident as it is saved. The verdict is about the whole case, so it comes from where that is judged.
    pub fn finish(
        self,
        verdict: CaseVerdict,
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
        let claim = |(kind, message): (_, Message)| DerivedClaim { kind, text: message.into() };
        let claims = self.claims.into_iter().map(claim).collect();
        let machines = self.machines.into_iter().map(LocalizedText::new).collect();
        let messages = DerivedIncidentMessages::for_entry(
            &entry,
            self.victim_summary,
            self.action,
            self.verify.unwrap_or_else(any_verification),
        );
        Ok(DerivedIncident {
            analysis_id: description.analysis_id.clone(),
            engine,
            database,
            display: description.display.clone(),
            revision_reference,
            victim_summary: messages.victim_summary.render(),
            original_interval,
            case: DerivedCase { machines, ..DerivedCase::new(verdict, claims, self.participants) },
            earlier: None,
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
