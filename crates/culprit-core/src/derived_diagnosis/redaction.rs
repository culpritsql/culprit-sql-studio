//! Reuse the existing SQL/prose sanitizer once at canonical export. Derived SQL is retained for direct reading;
//! it is not a native full-definition payload or executable current-catalog authority.
use super::{DerivedChange, DerivedFinding, DerivedIncident};
use crate::redact::redact_finding_for_profile;
use culprit_model::dialect::grammar::GrammarProfile;
use culprit_model::plan::DefinitionPayload;
use culprit_model::sql::{ProseSource, redact_prose_for_grammar};

fn sql(payload: &mut DefinitionPayload, grammar: &GrammarProfile) {
    payload.redact_for_grammar(grammar);
}
fn words(value: &mut String, grammar: &GrammarProfile, source: ProseSource) {
    *value = redact_prose_for_grammar(value, grammar, source);
}

impl DerivedIncident {
    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) -> culprit_model::error::Result<()> {
        self.project_wording(grammar)?;
        for query in
            self.affected_queries.iter_mut().chain(&mut self.culprit_queries).chain(&mut self.candidate_queries)
        {
            sql(&mut query.sql, grammar);
        }
        Ok(())
    }
}
impl DerivedFinding {
    pub fn redact_for_profile(&mut self, profile: &culprit_model::Profile) -> culprit_model::error::Result<()> {
        self.require_advice_owner(profile.id)?;
        self.finding = redact_finding_for_profile(&self.finding, profile)?;
        self.project_links(profile);
        Ok(())
    }

    /// The catalog-bound finding itself may already have been projected against its source snapshot.
    pub(crate) fn project_links(&mut self, profile: &culprit_model::Profile) {
        self.bind_advice_owner(profile);
        let grammar = profile.grammar();
        if let Some(query) = &mut self.query {
            sql(&mut query.sql, grammar);
        }
        if let Some(cause) = &mut self.cause {
            words(&mut cause.summary, grammar, ProseSource::Engine);
        }
    }
}
impl DerivedChange {
    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        let source = if self.change.source == culprit_model::events::EventSource::Mark {
            ProseSource::User
        } else {
            ProseSource::Engine
        };
        self.change.mark_id = None;
        self.change.title.redact(|message| redact_event_message(message, grammar, source));
        if let Some(detail) = &mut self.change.detail {
            detail.redact(|message| redact_event_message(message, grammar, source));
        }
    }
}

/// Retain catalog authority while redacting the saved arguments, not just the cached English rendering.
fn redact_event_message(message: &mut culprit_model::i18n::Message, grammar: &GrammarProfile, source: ProseSource) {
    culprit_model::redact::redact_recorded_message(message, &|text| redact_prose_for_grammar(text, grammar, source));
}
