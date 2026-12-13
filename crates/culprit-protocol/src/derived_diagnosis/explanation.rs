//! Compose the explanations supplied by the selected owners. A follow-up may add
//! historical context, but cannot confer causality or claim a different original.
use super::{DerivedDiagnosisDescription, messages::DerivedIncidentMessages};
use crate::{
    reports::incident_history_report::{IncidentHistoryEntry, IncidentHistoryEvidence},
    synthesis_output_budget::incident_queries::{QueryDetail, attribution, limit_details},
};
use culprit_model::{
    Result,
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
        }
    }
}

impl<Q> IncidentExplanation<Q> {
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

    pub fn from_messages(explanation: Message, action: Message, verify: Message) -> Self {
        Self { mechanism: Some(explanation), action: Some(action), verify: Some(verify), ..Self::default() }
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
pub struct ExplainedIncident<Q> {
    pub entry: IncidentHistoryEntry,
    pub messages: DerivedIncidentMessages,
    pub affected: Vec<Q>,
    pub culprits: Vec<Q>,
    pub candidates: Vec<Q>,
    pub attribution_status: DerivedAttributionStatus,
}

impl<Q: QueryDetail> IncidentExplanation<Q> {
    pub fn finish(
        mut self,
        mut entry: IncidentHistoryEntry,
        mut affected: Vec<Q>,
        description: &DerivedDiagnosisDescription,
    ) -> Result<ExplainedIncident<Q>> {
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
            append_context(&mut entry, evidence, description)?;
        }
        let messages = DerivedIncidentMessages::for_entry(
            &entry,
            self.victim_summary,
            self.mechanism,
            self.action,
            self.verify.unwrap_or_else(|| message!("view.synthesis.verify")),
        );
        Ok(ExplainedIncident {
            entry,
            messages,
            affected,
            culprits: self.culprits,
            candidates: self.candidates,
            attribution_status,
        })
    }
}

/// Unlike historical links recorded by the controller, newly added context must
/// cite a concrete receipt in this analysis's input selection.
fn append_context(
    entry: &mut IncidentHistoryEntry,
    evidence: IncidentHistoryEvidence,
    description: &DerivedDiagnosisDescription,
) -> Result<()> {
    let Some(reference) = &evidence.reference else {
        return Err(culprit_model::locate_error!(DeliveryProblem::Integrity.error()));
    };
    if !evidence.is_valid() || !description.contains_capture_for(reference) {
        return Err(culprit_model::locate_error!(DeliveryProblem::Integrity.error()));
    }
    if !entry.evidence.iter().any(|before| before.reference.as_ref() == Some(reference)) {
        entry.evidence.push(evidence);
    }
    Ok(())
}
