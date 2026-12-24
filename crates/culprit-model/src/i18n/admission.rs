//! Validate recorded product wording before trusting a rendered copy. A matching sentence
//! alone cannot authenticate unused arguments or the kind of a select or plural argument.
use super::{LanguageContext, Message, MessageValue, argument_kinds, english, languages, select_only_branches};
use crate::redact::{is_allowed_sequence_separator, is_valid_digits, is_valid_timestamp};

const MAX_MESSAGE_DEPTH: usize = 16;
const MAX_MESSAGE_NODES: usize = 512;

impl Message {
    /// Product wording consists solely of registered templates and closed punctuation.
    pub fn is_catalog_message(&self) -> bool {
        let mut remaining = MAX_MESSAGE_NODES;
        self.valid_catalog_tree(0, &mut remaining, false)
    }

    /// Product wording that can hold somebody else's words, such as an engine's message, in place of an argument.
    pub fn is_our_sentence(&self) -> bool {
        let mut remaining = MAX_MESSAGE_NODES;
        self.valid_catalog_tree(0, &mut remaining, true)
    }

    /// The saved language can differ from the current reader's language.
    pub fn matches_rendering(&self, text: &str) -> bool {
        !super::recording::holds_a_token(text) && self.is_catalog_message() && self.renders_as(text)
    }

    pub(crate) fn renders_as(&self, text: &str) -> bool {
        super::recording::paused(|| {
            self.render() == text
                || languages().iter().any(|language| self.render_in(&LanguageContext::new(&language.code)) == text)
        })
    }

    fn valid_catalog_tree(&self, depth: usize, remaining: &mut usize, foreign: bool) -> bool {
        if depth > MAX_MESSAGE_DEPTH || *remaining == 0 {
            return false;
        }
        *remaining -= 1;
        if let Self::Text { .. } = self {
            return foreign && depth > 0;
        }
        if let Self::Sequence { messages, separator } = self {
            return !messages.is_empty()
                && is_allowed_sequence_separator(separator)
                && messages.iter().all(|message| message.valid_catalog_tree(depth + 1, remaining, foreign));
        }
        let Some((key, arguments)) = self.as_catalog() else { return false };
        let english = english();
        let Some(template) = english.message_by_text(key) else { return false };
        let (Ok(kinds), Ok(branches)) = (argument_kinds(template), select_only_branches(template)) else {
            return false;
        };
        if !arguments.keys().eq(kinds.keys()) {
            return false;
        }
        arguments.iter().all(|(name, value)| match (kinds[name], value) {
            ("select", value) => match (branches.get(name), value) {
                (Some(declared), MessageValue::Keyword(keyword)) => declared.contains(keyword.as_str()),
                (Some(_), _) => false,
                // The sentence also prints this one, so it is any text.
                (None, value) => valid_scalar(value),
            },
            ("plural", MessageValue::Number(number)) => number.is_finite(),
            ("text", MessageValue::Message(nested)) => nested.valid_catalog_tree(depth + 1, remaining, foreign),
            ("text", value) => valid_scalar(value),
            _ => false,
        })
    }
}

impl MessageValue {
    /// As [`Message::matches_rendering`], for text that may be one measurement on its own. Plain text is no recipe.
    pub fn matches_rendering(&self, text: &str) -> bool {
        match self {
            Self::Message(message) => message.matches_rendering(text),
            Self::Text(_) | Self::EngineError(_) | Self::Keyword(_) | Self::Word(_) => false,
            measured => {
                let same = || measured.render_text() == text;
                valid_scalar(measured) && (same() || languages().iter().any(|lang| super::scope(&lang.code, same)))
            }
        }
    }
}

fn valid_scalar(value: &MessageValue) -> bool {
    match value {
        MessageValue::Text(_) | MessageValue::EngineError(_) | MessageValue::Word(_) => true,
        MessageValue::Digits(value) => is_valid_digits(value),
        MessageValue::Timestamp(value) => is_valid_timestamp(value),
        MessageValue::DateSpan { from, to } => is_valid_timestamp(from) && is_valid_timestamp(to),
        MessageValue::Number(value)
        | MessageValue::Count(value)
        | MessageValue::Duration(value)
        | MessageValue::Bytes(value)
        | MessageValue::Percent(value) => value.is_finite(),
        MessageValue::Message(_) | MessageValue::Keyword(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cached_sentence_cannot_authorize_missing_hidden_or_forged_arguments() {
        let original = crate::message!("common.list.pair", first = "one", last = "two");
        assert!(original.matches_rendering(&original.render()));
        assert!(!original.matches_rendering("forged"));
        let mut missing = original.clone();
        missing.as_catalog_mut().unwrap().1.remove("last");
        assert!(!missing.matches_rendering(&missing.render()));
        let mut extra = original;
        extra.as_catalog_mut().unwrap().1.insert("unused".into(), "secret".into());
        assert!(!extra.matches_rendering(&extra.render()));

        for bad in [
            MessageValue::keyword("wrong"),
            MessageValue::Digits("canary".into()),
            MessageValue::Timestamp("2026-02-31T12:00:00Z".into()),
            MessageValue::Count(f64::INFINITY),
            MessageValue::Message(Box::new("raw nested text".into())),
        ] {
            let forged = crate::message!("common.list.pair", first = bad, last = "two");
            assert!(!forged.is_catalog_message(), "{forged:?}");
        }
    }

    #[test]
    fn selects_and_plurals_require_declared_branches_and_finite_numbers() {
        let written = |scope: &str| crate::message!("view.incident_history.native_scope", scope = scope);
        assert!(written("database").is_catalog_message());
        // Saved bytes can hold what the product never writes.
        let saved = |scope: MessageValue| {
            let mut message = written("database");
            *message.as_catalog_mut().unwrap().1.get_mut("scope").unwrap() = scope;
            message
        };
        assert_eq!(saved(MessageValue::keyword("database")), written("database"));
        assert!(!saved("database".into()).is_catalog_message());
        let fallback = written("undeclared");
        assert_eq!(fallback, saved(MessageValue::keyword("other")));
        let unknown = saved(MessageValue::keyword("undeclared"));
        assert_eq!(fallback.render(), unknown.render());
        assert!(fallback.is_catalog_message());
        assert!(!unknown.matches_rendering(&fallback.render()));

        let count = |n: MessageValue| crate::message!("common.noun.index_change", n = n);
        assert!(count(MessageValue::Number(1.0)).is_catalog_message());
        assert!(!count(MessageValue::Number(f64::NAN)).is_catalog_message());
        assert!(!count(MessageValue::from("1")).is_catalog_message());
    }

    #[test]
    fn long_lists_and_many_sections_retain_their_arguments_without_excessive_depth() {
        let names = (0..64).map(|id| format!("column{id}")).collect::<Vec<_>>();
        let recipe = crate::message!("common.list.pair", first = MessageValue::list(&names), last = "tail");
        let english = LanguageContext::new("en");
        let rendered = recipe.render_in(&english);
        assert_eq!(rendered, format!("{} and column63 and tail", names[..63].join(", ")));
        assert!(recipe.matches_rendering(&rendered));

        let paragraph =
            crate::message!("view.incident_history.native_scope", scope = MessageValue::keyword("database"));
        let sections = (1..64).fold(paragraph.clone(), |all, _| Message::append_section(all, paragraph.clone()));
        assert!(sections.is_catalog_message());
        assert_eq!(sections.render().split("\n\n").count(), 64);
    }

    #[test]
    fn paragraphs_reject_unknown_punctuation_or_raw_fragments_at_any_depth() {
        let message = crate::message!("common.list.pair", first = "one", last = "two");
        assert!(Message::paragraph(vec![message.clone()]).is_catalog_message());
        assert!(!Message::sequence(vec![message.clone()], "private").is_catalog_message());
        assert!(!Message::paragraph(vec![message, Message::from("raw")]).is_catalog_message());
        assert!(!Message::paragraph(Vec::new()).is_catalog_message());
    }
}
