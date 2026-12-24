//! Keep recipes beside the durable incident. A projected history read alone carries display strings,
//! so it cannot be used to mint a new incident or to recover a key by comparing translated prose.
use crate::reports::incident_history_report::IncidentHistoryEntry;
use culprit_model::dialect::grammar::GrammarProfile;
use culprit_model::{
    Result,
    error_detail::DeliveryProblem,
    i18n::{Message, ReportText},
    redact::{redact_argument_values, redact_message_with},
    sql::{ProseSource, redact_prose_for_grammar},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct IncidentEvidenceMessages {
    pub label: Message,
    pub availability: Message,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct DerivedIncidentMessages {
    pub victim_summary: Message,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub mechanism: Option<Message>,
    pub developer_action: Message,
    pub verification: Message,
    pub scope_label: Message,
    pub title: Message,
    pub phase: Message,
    pub next_step: Message,
    pub reasons: Vec<Message>,
    pub evidence: Vec<IncidentEvidenceMessages>,
}

impl DerivedIncidentMessages {
    pub fn for_entry(
        entry: &IncidentHistoryEntry,
        victim_summary: Option<Message>,
        mechanism: Option<Message>,
        developer_action: Option<Message>,
        verification: Message,
    ) -> Self {
        Self {
            victim_summary: victim_summary.unwrap_or_else(|| entry.title.message()),
            mechanism,
            developer_action: developer_action.unwrap_or_else(|| entry.next_step.message()),
            verification,
            scope_label: entry.scope_label.message(),
            title: entry.title.message(),
            phase: entry.phase.message(),
            next_step: entry.next_step.message(),
            reasons: entry.reasons.iter().map(ReportText::message).collect(),
            evidence: entry
                .evidence
                .iter()
                .map(|link| IncidentEvidenceMessages {
                    label: link.label.message(),
                    availability: link.availability.message(),
                })
                .collect(),
        }
    }

    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        self.visit_mut(|message| {
            redact_message_with(message, &mut |role, text| {
                redact_argument_values(role, text, |text| redact_prose_for_grammar(text, grammar, ProseSource::User))
            })
        });
    }

    fn visit_mut(&mut self, mut visit: impl FnMut(&mut Message)) {
        let Self {
            victim_summary,
            mechanism,
            developer_action,
            verification,
            scope_label,
            title,
            phase,
            next_step,
            reasons,
            evidence,
        } = self;
        for message in [victim_summary, developer_action, verification, scope_label, title, phase, next_step] {
            visit(message);
        }
        if let Some(message) = mechanism {
            visit(message);
        }
        for reason in reasons {
            visit(reason);
        }
        for IncidentEvidenceMessages { label, availability } in evidence {
            visit(label);
            visit(availability);
        }
    }

    pub fn matches_history(&self, entry: &IncidentHistoryEntry) -> bool {
        self.scope_label.matches_rendering(&entry.scope_label)
            && self.title.matches_rendering(&entry.title)
            && self.phase.matches_rendering(&entry.phase)
            && self.next_step.matches_rendering(&entry.next_step)
            && self.reasons.len() == entry.reasons.len()
            && self.reasons.iter().zip(&entry.reasons).all(|(recipe, text)| recipe.matches_rendering(text))
            && self.evidence.len() == entry.evidence.len()
            && self.evidence.iter().zip(&entry.evidence).all(|(recipe, link)| {
                recipe.label.matches_rendering(&link.label) && recipe.availability.matches_rendering(&link.availability)
            })
    }

    /// Keep all evidence links and reasons in their original positions when changing language.
    pub fn render_history(&self, entry: &mut IncidentHistoryEntry) -> Result<()> {
        if entry.evidence.len() != self.evidence.len() || entry.reasons.len() != self.reasons.len() {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        entry.title = self.title.clone().into();
        entry.phase = self.phase.clone().into();
        entry.scope_label = self.scope_label.clone().into();
        entry.next_step = self.next_step.clone().into();
        entry.reasons = self.reasons.iter().cloned().map(ReportText::from).collect();
        for (link, recipe) in entry.evidence.iter_mut().zip(&self.evidence) {
            link.label = recipe.label.clone().into();
            link.availability = recipe.availability.clone().into();
        }
        Ok(())
    }
}
