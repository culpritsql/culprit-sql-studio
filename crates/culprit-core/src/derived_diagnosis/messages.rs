//! A reader may change the display language only after matching the complete saved rendering.
use super::{DerivedIncident, Result, invalid};
use culprit_model::{dialect::grammar::GrammarProfile, i18n::Message};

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
        self.messages.redact_for_grammar(grammar);
        self.render_wording()
    }

    /// Render again only on a reader-owned copy. Never rewrite a saved artifact to select a language.
    pub fn refresh_language(&mut self) -> Result<()> {
        if !self.has_recorded_wording() {
            return Err(invalid());
        }
        self.render_wording()
    }

    fn render_wording(&mut self) -> Result<()> {
        let messages = &self.messages;
        messages.render_history(&mut self.entry)?;
        self.victim_summary = messages.victim_summary.render();
        self.mechanism = messages.mechanism.as_ref().map(Message::render);
        self.developer_action = messages.developer_action.render();
        self.verification = messages.verification.render();
        Ok(())
    }
}
