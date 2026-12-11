//! Reuse the existing SQL/prose sanitizer once at canonical export. Derived SQL is retained for direct reading;
//! it is not a native full-definition payload or executable current-catalog authority.
use super::{DefinitionPayload, DerivedChange, DerivedFinding, DerivedIncident};
use crate::{
    dialect::GrammarProfile,
    redact::{ProseSource, redact_finding_for_grammar, redact_prose_for_grammar},
};

fn sql(payload: &mut DefinitionPayload, grammar: &GrammarProfile) {
    payload.redact_for_grammar(grammar);
}
fn words(value: &mut String, grammar: &GrammarProfile, source: ProseSource) {
    *value = redact_prose_for_grammar(value, grammar, source);
}

/// Re-render a recorded catalog message after its arguments are redacted. Unrecorded prose is product text.
fn rerender(value: &mut String, recorded: Option<&mut crate::i18n::Message>, grammar: &GrammarProfile) {
    if let Some(message) = recorded {
        redact_event_message(message, grammar, ProseSource::User);
        *value = message.render();
    } else {
        words(value, grammar, ProseSource::Product);
    }
}
impl DerivedIncident {
    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        // A recorded message is re-rendered after its arguments are redacted. Unrecorded product prose keeps
        // short counts (class I); a field with a message is never also scanned as raw text.
        rerender(&mut self.victim_summary, self.messages.victim_summary.as_mut(), grammar);
        rerender(&mut self.developer_action, self.messages.developer_action.as_mut(), grammar);
        words(&mut self.entry.title, grammar, ProseSource::Product);
        words(&mut self.entry.next_step, grammar, ProseSource::Product);
        words(&mut self.verification, grammar, ProseSource::Product);
        words(&mut self.entry.phase, grammar, ProseSource::Product);
        if let Some(value) = &mut self.mechanism {
            rerender(value, self.messages.mechanism.as_mut(), grammar);
        } else {
            self.messages.mechanism = None;
        }
        for evidence in &mut self.entry.evidence {
            words(&mut evidence.label, grammar, ProseSource::Product);
            words(&mut evidence.availability, grammar, ProseSource::Product);
        }
        let mut covered = vec![false; self.entry.reasons.len()];
        for message in &mut self.messages.reasons {
            let before = message.render();
            redact_event_message(message, grammar, ProseSource::User);
            let after = message.render();
            for (reason, flag) in self.entry.reasons.iter_mut().zip(covered.iter_mut()) {
                if !*flag && reason == &before {
                    *reason = after.clone();
                    *flag = true;
                }
            }
        }
        for (reason, flag) in self.entry.reasons.iter_mut().zip(&covered) {
            if !flag {
                words(reason, grammar, ProseSource::Product);
            }
        }
        for query in
            self.affected_queries.iter_mut().chain(&mut self.culprit_queries).chain(&mut self.candidate_queries)
        {
            sql(&mut query.sql, grammar);
        }
    }
}
impl DerivedFinding {
    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        self.finding = redact_finding_for_grammar(&self.finding, grammar);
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
        let source =
            if self.change.source == crate::EventSource::Mark { ProseSource::User } else { ProseSource::Engine };
        self.change.title.redact(|message| redact_event_message(message, grammar, source));
        if let Some(detail) = &mut self.change.detail {
            detail.redact(|message| redact_event_message(message, grammar, source));
        }
    }
}

/// Retain catalog authority while redacting the saved arguments, not just the cached English rendering.
fn redact_event_message(message: &mut crate::i18n::Message, grammar: &GrammarProfile, source: ProseSource) {
    use crate::i18n::{Message, MessageValue};
    match message {
        Message::Text { text } => words(text, grammar, source),
        Message::Sequence { messages, separator } => {
            if !matches!(separator.as_str(), " " | ", " | "; " | ": " | "\n") {
                words(separator, grammar, source);
            }
            for message in messages {
                redact_event_message(message, grammar, source);
            }
        }
        Message::Catalog { arguments, .. } => {
            let redact_text = |text: &str| redact_prose_for_grammar(text, grammar, source);
            for value in arguments.values_mut() {
                match value {
                    MessageValue::Message(message) => redact_event_message(message, grammar, source),
                    MessageValue::Text(_)
                    | MessageValue::EngineError(_)
                    | MessageValue::Timestamp(_)
                    | MessageValue::DateSpan { .. }
                    | MessageValue::Digits(_)
                    | MessageValue::Number(_)
                    | MessageValue::Count(_)
                    | MessageValue::Duration(_)
                    | MessageValue::Bytes(_)
                    | MessageValue::Percent(_) => {
                        culprit_model::redact::redact_recorded_value(value, &redact_text);
                    }
                }
            }
        }
    }
}
