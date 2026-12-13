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
        self.valid_catalog_tree(0, &mut remaining)
    }

    /// The saved language can differ from the current reader's language.
    pub fn matches_rendering(&self, text: &str) -> bool {
        self.is_catalog_message() && self.renders_as(text)
    }

    pub(crate) fn renders_as(&self, text: &str) -> bool {
        self.render() == text
            || languages().iter().any(|language| self.render_in(&LanguageContext::new(&language.code)) == text)
    }

    fn valid_catalog_tree(&self, depth: usize, remaining: &mut usize) -> bool {
        if depth > MAX_MESSAGE_DEPTH || *remaining == 0 {
            return false;
        }
        *remaining -= 1;
        if let Self::Sequence { messages, separator } = self {
            return !messages.is_empty()
                && is_allowed_sequence_separator(separator)
                && messages.iter().all(|message| message.valid_catalog_tree(depth + 1, remaining));
        }
        let Some((key, arguments)) = self.as_catalog() else { return false };
        let english = english();
        let Some(template) = english.message_by_text(key) else { return false };
        let Ok(kinds) = argument_kinds(template) else { return false };
        if !arguments.keys().eq(kinds.keys()) {
            return false;
        }
        arguments.iter().all(|(name, value)| match (kinds[name], value) {
            ("select", MessageValue::Keyword(keyword)) => select_only_branches(template)
                .is_ok_and(|branches| branches.get(name).is_some_and(|values| values.contains(keyword.as_str()))),
            ("plural", MessageValue::Number(number)) => number.is_finite(),
            ("text", MessageValue::Message(nested)) => nested.valid_catalog_tree(depth + 1, remaining),
            ("text", value) => valid_scalar(value),
            _ => false,
        })
    }
}

fn valid_scalar(value: &MessageValue) -> bool {
    match value {
        MessageValue::Text(_) | MessageValue::EngineError(_) => true,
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
            Message::from("raw nested text").into(),
        ] {
            let forged = crate::message!("common.list.pair", first = bad, last = "two");
            assert!(!forged.is_catalog_message(), "{forged:?}");
        }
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
