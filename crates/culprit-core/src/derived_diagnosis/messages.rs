//! Keep recipes beside the durable incident. A projected history read alone carries display strings,
//! so it cannot be used to mint a new incident or to recover a key by comparing translated prose.
use super::{DerivedIncident, IncidentHistoryEntry, Result, invalid};
use culprit_model::dialect::grammar::GrammarProfile;
use culprit_model::{
    i18n::{Message, ReportText},
    redact::redact_message_with,
    sql::{ProseSource, redact_prose_for_grammar},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct IncidentEvidenceMessages {
    pub label: Message,
    pub availability: Message,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[ts(export)]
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

    fn matches_history(&self, entry: &IncidentHistoryEntry) -> bool {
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
}

impl DerivedIncident {
    pub(super) fn has_recorded_wording(&self) -> bool {
        let messages = &self.messages;
        messages.victim_summary.matches_rendering(&self.victim_summary)
            && messages.developer_action.matches_rendering(&self.developer_action)
            && messages.verification.matches_rendering(&self.verification)
            && match (&messages.mechanism, &self.mechanism) {
                (Some(recipe), Some(text)) => recipe.matches_rendering(text),
                (None, None) => true,
                _ => false,
            }
            && messages.matches_history(&self.entry)
    }

    pub(super) fn project_wording(&mut self, grammar: &GrammarProfile) -> Result<()> {
        if !self.has_recorded_wording() {
            return Err(invalid());
        }
        self.messages.visit_mut(|message| {
            redact_message_with(message, &mut |_, text| redact_prose_for_grammar(text, grammar, ProseSource::User))
        });
        self.render_wording();
        Ok(())
    }

    /// Render again only on a reader-owned copy. Never rewrite a saved artifact to select a language.
    pub fn refresh_language(&mut self) -> Result<()> {
        if !self.has_recorded_wording() {
            return Err(invalid());
        }
        self.render_wording();
        Ok(())
    }

    fn render_wording(&mut self) {
        let messages = &self.messages;
        self.victim_summary = messages.victim_summary.render();
        self.mechanism = messages.mechanism.as_ref().map(Message::render);
        self.developer_action = messages.developer_action.render();
        self.verification = messages.verification.render();
        let entry = &mut self.entry;
        entry.title = messages.title.clone().into();
        entry.phase = messages.phase.clone().into();
        entry.scope_label = messages.scope_label.clone().into();
        entry.next_step = messages.next_step.clone().into();
        entry.reasons = messages.reasons.iter().cloned().map(ReportText::from).collect();
        for (link, recipe) in entry.evidence.iter_mut().zip(&messages.evidence) {
            link.label = recipe.label.clone().into();
            link.availability = recipe.availability.clone().into();
        }
    }
}
