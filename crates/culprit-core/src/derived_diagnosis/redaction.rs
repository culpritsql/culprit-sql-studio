//! Reuse the existing SQL/prose sanitizer once at canonical export. Derived SQL is retained for direct reading;
//! it is not a native full-definition payload or executable current-catalog authority.
use super::*;
use crate::{
    Engine,
    dialect::GrammarProfile,
    redact::{redact_finding_for_grammar, redact_prose_for_grammar},
};

fn sql(payload: &mut DefinitionPayload, grammar: &GrammarProfile) {
    if let DefinitionPayload::Available { text, .. } = payload {
        *payload = DefinitionPayload::sql_with_grammar(text, grammar);
    }
}
fn words(value: &mut String, grammar: &GrammarProfile) {
    *value = redact_prose_for_grammar(value, grammar);
}
impl DerivedIncident {
    pub fn redact(&mut self, engine: Engine) {
        self.redact_for_grammar(engine.grammar());
    }

    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        for value in [
            &mut self.victim_summary,
            &mut self.developer_action,
            &mut self.verification,
            &mut self.entry.title,
            &mut self.entry.phase,
            &mut self.entry.next_step,
        ] {
            words(value, grammar);
        }
        if let Some(value) = &mut self.mechanism {
            words(value, grammar);
        }
        for evidence in &mut self.entry.evidence {
            words(&mut evidence.label, grammar);
            words(&mut evidence.availability, grammar);
        }
        for value in &mut self.entry.reasons {
            words(value, grammar);
        }
        for query in
            self.affected_queries.iter_mut().chain(&mut self.culprit_queries).chain(&mut self.candidate_queries)
        {
            sql(&mut query.sql, grammar);
        }
    }
}
impl DerivedFinding {
    pub fn redact(&mut self, engine: Engine) {
        self.redact_for_grammar(engine.grammar());
    }

    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        self.finding = redact_finding_for_grammar(&self.finding, grammar);
        if let Some(query) = &mut self.query {
            sql(&mut query.sql, grammar);
        }
        if let Some(cause) = &mut self.cause {
            words(&mut cause.summary, grammar);
        }
    }
}
impl DerivedChange {
    pub fn redact(&mut self, engine: Engine) {
        self.redact_for_grammar(engine.grammar());
    }

    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        self.change.title.redact(|message| redact_event_message(message, grammar));
        if let Some(detail) = &mut self.change.detail {
            detail.redact(|message| redact_event_message(message, grammar));
        }
    }
}

/// Retain catalog authority while redacting the saved arguments, not just the cached English rendering.
fn redact_event_message(message: &mut crate::i18n::Message, grammar: &GrammarProfile) {
    use crate::i18n::{Message, MessageValue};
    match message {
        Message::Text { text } => words(text, grammar),
        Message::Sequence { messages, separator } => {
            words(separator, grammar);
            for message in messages {
                redact_event_message(message, grammar);
            }
        }
        Message::Catalog { arguments, .. } => {
            for value in arguments.values_mut() {
                match value {
                    MessageValue::Text(text) => words(text, grammar),
                    MessageValue::Message(message) => redact_event_message(message, grammar),
                    _ => {}
                }
            }
        }
    }
}
