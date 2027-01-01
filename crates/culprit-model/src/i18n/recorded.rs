//! Catalog references retained with observations. Store arguments before formatting, then render for the reader.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{Arg, CatalogKey, LanguageContext, StoredCatalogKey, borrow_catalog_key, store_catalog_key};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum Message {
    /// Database text, identifiers, SQL, or user-authored text.
    Text { text: String },
    Catalog {
        #[ts(as = "String")]
        key: StoredCatalogKey,
        arguments: BTreeMap<String, MessageValue>,
    },
    /// Whole messages forming a paragraph, or a list of definitions separated by punctuation.
    Sequence { messages: Vec<Message>, separator: String },
}

/// Closed select-branch keyword. Product code constructs keywords only from `&'static str`;
/// deserialized values are validated against the catalog message's declared `select` branches
/// on render and redaction, clamping unknown values to `"other"`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(transparent)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct MessageKeyword(String);

impl MessageKeyword {
    pub fn new(value: &'static str) -> Self {
        Self(value.to_owned())
    }

    pub fn other() -> Self {
        Self("other".to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `text` when the catalog declares it as a branch, and the branch for everything else otherwise.
    fn declared(text: &str, branches: &std::collections::BTreeSet<String>) -> Self {
        Self(if branches.contains(text) { text } else { "other" }.to_owned())
    }

    pub fn clamp_to_other(&mut self) {
        self.0.clear();
        self.0.push_str("other");
    }
}

/// A text that can't quote a value from a query: a fixed one, one from a closed list, what a server calls a state,
/// what a setting is set to, what something is called or a statement of our advice. Only [`MessageValue::word`],
/// [`MessageValue::fixed`], [`MessageValue::one_of`], [`MessageValue::state_word`], [`MessageValue::name`],
/// [`MessageValue::names`], [`crate::AdviceSql::in_a_sentence`] and a setting's own value make one.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(transparent)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct MessageWord(String);

impl MessageWord {
    /// What a setting is set to, the name of something, or a statement whose values are already gone.
    pub(crate) fn setting(value: &str) -> Self {
        Self(value.to_owned())
    }

    /// Take a password or a key out of it, which a setting can hold.
    pub(crate) fn clean(&mut self) {
        self.0 = crate::without_secrets(&self.0).into_owned();
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum MessageValue {
    Text(String),
    /// Closed select-branch keyword constructed from `&'static str` in product code.
    Keyword(#[ts(as = "String")] MessageKeyword),
    /// A word that every shared copy shows, whatever its argument is called.
    Word(#[ts(as = "String")] MessageWord),
    /// Private engine text, including error details and source identifiers. Keep the existing wire tag.
    EngineError(String),
    Number(f64),
    Count(f64),
    Duration(f64),
    Bytes(f64),
    Percent(f64),
    /// A decimal wire representation whose precision is retained, without grouping (format::digits).
    Digits(String),
    /// A validated timestamp rendered verbatim when valid and withheld if tampered.
    Timestamp(String),
    DateSpan {
        from: String,
        to: String,
    },
    Message(Box<Message>),
}

pub(crate) enum MessageLeafMut<'a> {
    Text(&'a mut String),
    Argument(&'a str, &'a mut MessageValue),
}

impl Message {
    pub fn is_translatable(&self) -> bool {
        match self {
            Self::Text { .. } => false,
            Self::Catalog { .. } => true,
            Self::Sequence { messages, .. } => messages.iter().any(Self::is_translatable),
        }
    }

    #[cfg(not(culprit_browser_catalog))]
    pub fn catalog(key: CatalogKey<'_>, arguments: &[(&str, MessageValue)]) -> Self {
        Self::with_catalog_key(store_catalog_key(key), arguments)
    }

    #[cfg(culprit_browser_catalog)]
    pub fn catalog(key: CatalogKey<'static>, arguments: &[(&str, MessageValue)]) -> Self {
        Self::with_catalog_key(store_catalog_key(key), arguments)
    }

    fn with_catalog_key(key: StoredCatalogKey, arguments: &[(&str, MessageValue)]) -> Self {
        let mut arguments: BTreeMap<_, _> =
            arguments.iter().map(|(name, value)| (name.to_string(), value.clone())).collect();
        // What a select reads is one of the words its message declares, never a value of its own.
        let template = super::english_template(borrow_catalog_key(&key));
        for (name, declared) in template.iter().flat_map(|template| &template.branches) {
            if let Some(value) = arguments.get_mut(name)
                && let MessageValue::Text(word) | MessageValue::Keyword(MessageKeyword(word)) = value
            {
                *value = MessageValue::Keyword(MessageKeyword::declared(word, declared));
            }
        }
        // A plural goes by the exact number. With a rounded one the sentence would be refused as soon as somebody checks it.
        for (name, kind) in template.iter().flat_map(|template| &template.kinds) {
            if *kind == "plural"
                && let Some(value) = arguments.get_mut(name)
                && let MessageValue::Count(number) = value
            {
                *value = MessageValue::Number(*number);
            }
        }
        Self::Catalog { key, arguments }
    }

    pub fn sequence(messages: Vec<Message>, separator: &str) -> Self {
        Self::Sequence { messages, separator: separator.into() }
    }

    pub fn paragraph(messages: Vec<Message>) -> Self {
        Self::sequence(messages, " ")
    }

    /// Join sentences in reading order. Both spellings express the caller's intent.
    pub fn prepend_paragraph(lead: Message, existing: Message) -> Self {
        Self::append_paragraph(lead, existing)
    }

    pub fn append_paragraph(existing: Message, tail: Message) -> Self {
        Self::join(existing, tail, " ")
    }

    /// Keep a series of independent paragraphs flat, regardless of how many producers contribute.
    pub fn append_section(existing: Message, tail: Message) -> Self {
        Self::join(existing, tail, "\n\n")
    }

    fn join(first: Message, last: Message, separator: &str) -> Self {
        let mut parts = Vec::new();
        first.push_parts(separator, &mut parts);
        last.push_parts(separator, &mut parts);
        Self::sequence(parts, separator)
    }

    fn push_parts(self, between: &str, out: &mut Vec<Message>) {
        match self {
            Self::Sequence { messages, separator } if separator == between => {
                for item in messages {
                    item.push_parts(between, out);
                }
            }
            other => out.push(other),
        }
    }

    /// This message with `then` wherever it says exactly `said`. `None` if nothing is left of it.
    pub fn saying_instead(self, said: &Message, then: Option<&Message>) -> Option<Message> {
        if self == *said {
            return then.cloned();
        }
        let Self::Sequence { messages, separator } = self else { return Some(self) };
        let left: Vec<_> = messages.into_iter().filter_map(|part| part.saying_instead(said, then)).collect();
        (!left.is_empty()).then(|| Self::sequence(left, &separator))
    }

    /// Whether this message is `said`, or has it as one of its sentences.
    pub fn says(&self, said: &Message) -> bool {
        self == said || matches!(self, Self::Sequence { messages, .. } if messages.iter().any(|part| part.says(said)))
    }

    /// Replace occurrences of `from` with `to` across every rendered text leaf in this message.
    pub fn replace_text(&mut self, from: &str, to: &str) {
        self.visit_leaves_mut(&mut |leaf| match leaf {
            MessageLeafMut::Text(text)
            | MessageLeafMut::Argument(_, MessageValue::Text(text) | MessageValue::EngineError(text)) => {
                if text.contains(from) {
                    *text = text.replace(from, to);
                }
            }
            MessageLeafMut::Argument(_, _) => {}
        });
    }

    pub fn list(messages: Vec<Message>) -> Self {
        Self::joined_list(&messages, crate::catalog_key!("common.list.pair"))
    }

    pub(crate) fn joined_list(messages: &[Message], pair: CatalogKey<'static>) -> Self {
        match messages {
            [] => Self::from(""),
            [only] => only.clone(),
            [prefix @ .., first, last] => Self::joined_values(prefix, first, last, pair),
        }
    }

    fn joined_values<T>(prefix: &[T], first: &T, last: &T, pair: CatalogKey<'static>) -> Self
    where
        for<'a> MessageValue: From<&'a T>,
    {
        let tail = Self::catalog(pair, &[("first", first.into()), ("last", last.into())]);
        if prefix.is_empty() {
            return tail;
        }
        crate::message!("common.list.more", first = MessageValue::list_prefix(prefix), rest = tail)
    }

    /// Render the recipe and all nested arguments using the request's language.
    pub fn render_in(&self, context: &LanguageContext) -> String {
        context.with_formatters(|| self.render())
    }

    pub fn render(&self) -> String {
        if self.as_catalog().is_some()
            && let Some(token) = super::recording::recipe_token(self)
        {
            return token;
        }
        match self {
            Self::Text { text } => text.clone(),
            Self::Catalog { key, arguments } => {
                let template = super::english_template(borrow_catalog_key(key));
                let arguments: Vec<_> = arguments
                    .iter()
                    .map(|(name, value)| {
                        let rendered = match value {
                            MessageValue::Keyword(kw) => {
                                let allowed = template
                                    .as_ref()
                                    .and_then(|template| template.branches.get(name))
                                    .is_some_and(|set| set.contains(kw.as_str()));
                                Arg::Text(if allowed { kw.as_str().to_owned() } else { "other".to_owned() })
                            }
                            other => other.render(),
                        };
                        (name.as_str(), rendered)
                    })
                    .collect();
                super::t(borrow_catalog_key(key), &arguments)
            }
            Self::Sequence { messages, separator } => {
                messages.iter().map(Self::render).collect::<Vec<_>>().join(separator)
            }
        }
    }

    /// Borrow the catalog key and arguments if this message is a `Catalog` variant.
    pub(crate) fn as_catalog(&self) -> Option<(CatalogKey<'_>, &BTreeMap<String, MessageValue>)> {
        match self {
            Self::Catalog { key, arguments } => Some((borrow_catalog_key(key), arguments)),
            Self::Text { .. } | Self::Sequence { .. } => None,
        }
    }

    /// Mutably borrow the catalog key text and arguments if this message is a `Catalog` variant.
    pub(crate) fn as_catalog_mut(&mut self) -> Option<(&str, &mut BTreeMap<String, MessageValue>)> {
        match self {
            Self::Catalog { key, arguments } => Some((super::catalog_key_text(borrow_catalog_key(key)), arguments)),
            Self::Text { .. } | Self::Sequence { .. } => None,
        }
    }

    /// Mutably walk every leaf `Message::Text` and every non-message catalog argument recursively.
    pub(crate) fn visit_leaves_mut(&mut self, visit: &mut dyn FnMut(MessageLeafMut<'_>)) {
        self.visit_leaves_mut_inner(None, None, visit);
    }

    /// Sanitize message structure for redaction (unregistered catalog keys become `placeholder`,
    /// disallowed sequence separators become `" "`, unknown `Keyword` arguments clamp to `"other"`)
    /// and visit every remaining leaf `Message::Text` and non-message catalog argument.
    pub(crate) fn redact_leaves_mut(&mut self, placeholder: &str, visit: &mut dyn FnMut(MessageLeafMut<'_>)) {
        self.visit_leaves_mut_inner(None, Some(placeholder), visit);
    }

    /// `role` is the argument this message fills. The items of a list have that role, not one of their own.
    fn visit_leaves_mut_inner(
        &mut self,
        role: Option<&str>,
        redact_placeholder: Option<&str>,
        visit: &mut dyn FnMut(MessageLeafMut<'_>),
    ) {
        match self {
            Self::Text { text } => visit(MessageLeafMut::Text(text)),
            Self::Sequence { messages, separator } => {
                if redact_placeholder.is_some() && !crate::redact::is_allowed_sequence_separator(separator) {
                    *separator = " ".into();
                }
                for message in messages {
                    message.visit_leaves_mut_inner(role, redact_placeholder, visit);
                }
            }
            Self::Catalog { key, arguments } => {
                let key_str = super::catalog_key_text(borrow_catalog_key(key));
                let list = role.filter(|_| key_str.starts_with("common.list."));
                let branches = if let Some(placeholder) = redact_placeholder {
                    let Some(branches) = super::catalog_select_branches(borrow_catalog_key(key)) else {
                        *self = Self::Text { text: placeholder.into() };
                        return;
                    };
                    Some(branches)
                } else {
                    None
                };
                for (name, value) in arguments {
                    let role = list.unwrap_or(name);
                    match value {
                        MessageValue::Message(nested) => {
                            nested.visit_leaves_mut_inner(Some(role), redact_placeholder, visit)
                        }
                        MessageValue::Keyword(kw) if branches.is_some() => {
                            if !branches
                                .as_ref()
                                .and_then(|map| map.get(name))
                                .is_some_and(|set| set.contains(kw.as_str()))
                            {
                                kw.clamp_to_other();
                            }
                        }
                        MessageValue::Keyword(_)
                        | MessageValue::Word(_)
                        | MessageValue::Text(_)
                        | MessageValue::EngineError(_)
                        | MessageValue::Timestamp(_)
                        | MessageValue::Number(_)
                        | MessageValue::Count(_)
                        | MessageValue::Duration(_)
                        | MessageValue::Bytes(_)
                        | MessageValue::Percent(_)
                        | MessageValue::Digits(_)
                        | MessageValue::DateSpan { .. } => visit(MessageLeafMut::Argument(role, value)),
                    }
                }
            }
        }
    }
}

impl MessageValue {
    /// Engine-supplied text that can be rendered verbatim only with a grant.
    pub fn private_engine_text(text: impl Into<String>) -> Self {
        Self::EngineError(text.into())
    }

    /// Keep identifiers as individual arguments so each can be masked and the list can be translated.
    pub fn list(items: &[String]) -> Self {
        Self::joined(items, crate::catalog_key!("common.list.pair"))
    }

    pub fn list_or(items: &[String]) -> Self {
        Self::joined(items, crate::catalog_key!("common.list.pair_or"))
    }

    /// What several things are called, for a sentence whose argument doesn't say so by its own name. As [`Self::name`] for
    /// each of them: a list has the role of its argument, and a role that isn't a name hides every item.
    pub fn names<T: AsRef<str>>(items: &[T]) -> Self {
        Self::joined(&Self::each_name(items), crate::catalog_key!("common.list.pair"))
    }

    /// The same for values that say themselves whether they are names.
    pub fn each(items: &[Self]) -> Self {
        Self::joined(items, crate::catalog_key!("common.list.pair"))
    }

    /// As [`Self::names`], for a choice between them.
    pub fn names_or<T: AsRef<str>>(items: &[T]) -> Self {
        Self::joined(&Self::each_name(items), crate::catalog_key!("common.list.pair_or"))
    }

    fn each_name<T: AsRef<str>>(items: &[T]) -> Vec<Self> {
        items.iter().map(|item| Self::name(item.as_ref())).collect()
    }

    fn joined<T>(items: &[T], pair: CatalogKey<'static>) -> Self
    where
        for<'a> Self: From<&'a T>,
    {
        match items {
            [] => Self::Text(String::new()),
            [only] => only.into(),
            [prefix @ .., first, last] => Message::joined_values(prefix, first, last, pair).into(),
        }
    }

    // A wide index or projection should not need one level of nesting per column.
    // Only the final pair gets a conjunction. Every prefix uses the catalog's list separator.
    fn list_prefix<T>(items: &[T]) -> Self
    where
        for<'a> Self: From<&'a T>,
    {
        match items {
            [] => Self::Text(String::new()),
            [only] => only.into(),
            _ => {
                let (left, right) = items.split_at(items.len() / 2);
                crate::message!("common.list.more", first = Self::list_prefix(left), rest = Self::list_prefix(right))
                    .into()
            }
        }
    }

    /// A fixed word, such as the name of a state, or a whole statement that Culprit wrote.
    pub fn word(word: &'static str) -> Self {
        Self::fixed(&[word])
    }

    /// As [`Self::word`], for a text made of several fixed parts.
    pub fn fixed(parts: &[&'static str]) -> Self {
        Self::Word(MessageWord(parts.concat()))
    }

    /// What something is called, or the type of a column, for a sentence whose argument doesn't say so by its own name.
    /// Never a text from a table or a statement.
    pub fn name(text: &str) -> Self {
        Self::Word(MessageWord::setting(text))
    }

    /// What the server calls a state or the reason of one, from a column that holds only such words. Any other text can
    /// quote a value, so sharing hides it like an engine's message.
    pub fn state_word(text: &str) -> Self {
        if crate::redact::is_state_word(text) { Self::name(text) } else { Self::EngineError(text.to_owned()) }
    }

    /// What a plan calls something, when it's one of the `known` words. Any other text can quote a value, so sharing
    /// hides it like an engine's message.
    pub fn one_of(text: &str, known: &[&'static str]) -> Self {
        known
            .iter()
            .find(|word| **word == text)
            .map_or_else(|| Self::EngineError(text.to_owned()), |word| Self::word(word))
    }

    /// Construct a closed select-branch keyword from a static string literal.
    pub fn keyword(value: &'static str) -> Self {
        Self::Keyword(MessageKeyword::new(value))
    }

    fn render(&self) -> Arg {
        match self {
            Self::Text(value) | Self::EngineError(value) | Self::Word(MessageWord(value)) => value.into(),
            // Standalone keywords have no enclosing catalog template to declare branches; never echo raw input.
            Self::Keyword(_) => "other".into(),
            Self::Number(value) => (*value).into(),
            Self::Count(value) => crate::format::count(*value).into(),
            Self::Duration(value) => crate::format::duration(*value).into(),
            Self::Bytes(value) => crate::format::bytes(*value).into(),
            Self::Percent(value) => crate::format::percent(*value).into(),
            Self::Digits(value) => crate::format::digits(value.clone()).into(),
            Self::Timestamp(value) => value.into(),
            Self::DateSpan { from, to } => crate::span_when(from, to).into(),
            Self::Message(message) => message.render().into(),
        }
    }

    /// Render a standalone recorded value into plain text in the active language.
    pub fn render_text(&self) -> String {
        match self {
            Self::Text(value) | Self::EngineError(value) | Self::Word(MessageWord(value)) => value.clone(),
            Self::Keyword(_) => "other".to_owned(),
            Self::Number(value) | Self::Count(value) => crate::format::count(*value),
            Self::Duration(value) => crate::format::duration(*value),
            Self::Bytes(value) => crate::format::bytes(*value),
            Self::Percent(value) => crate::format::percent(*value),
            Self::Digits(value) => crate::format::digits(value.clone()),
            Self::Timestamp(value) => value.clone(),
            Self::DateSpan { from, to } => crate::span_when(from, to),
            Self::Message(message) => message.render(),
        }
    }
}

impl From<String> for Message {
    fn from(text: String) -> Self {
        Self::Text { text }
    }
}
impl From<&str> for Message {
    fn from(text: &str) -> Self {
        text.to_string().into()
    }
}
impl From<&String> for Message {
    fn from(text: &String) -> Self {
        text.clone().into()
    }
}
impl From<&Message> for Message {
    fn from(message: &Message) -> Self {
        message.clone()
    }
}
impl From<&MessageValue> for MessageValue {
    fn from(value: &MessageValue) -> Self {
        value.clone()
    }
}
impl From<String> for MessageValue {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}
impl From<&str> for MessageValue {
    fn from(value: &str) -> Self {
        Self::Text(value.into())
    }
}
impl From<&String> for MessageValue {
    fn from(value: &String) -> Self {
        Self::Text(value.clone())
    }
}
impl From<Message> for MessageValue {
    fn from(value: Message) -> Self {
        match value {
            Message::Text { text } => Self::Text(text),
            message => Self::Message(Box::new(message)),
        }
    }
}
impl From<&Message> for MessageValue {
    fn from(value: &Message) -> Self {
        value.clone().into()
    }
}
macro_rules! number_value {
    ($($ty:ty),*) => { $(impl From<$ty> for MessageValue {
        fn from(value: $ty) -> Self { Self::Number(value as f64) }
    })* };
}
number_value!(f64, f32, u8, u16, u32, u64, usize, i32, i64);

/// Record a catalog key and its unformatted arguments instead of recording the current language's words.
#[macro_export]
macro_rules! message {
    ($key:tt $(, $name:ident = $value:expr)* $(,)?) => {
        $crate::i18n::Message::catalog($crate::catalog_key!($key), &[$((stringify!($name), ($value).into())),*])
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_part_of_a_message_is_replaced_or_left_out_wherever_it_stands() {
        let said = || Message::from("It isn't known.");
        let inner = Message::append_paragraph("Session 8 has the lock.".into(), said());
        let text = Message::append_section(inner, "Look again.".into());
        let then = Message::from("It took the lock.");
        let told = |message: Message, then| message.saying_instead(&said(), then).map(|left| left.render());
        let known = "Session 8 has the lock. It took the lock.\n\nLook again.";
        assert_eq!(told(text.clone(), Some(&then)).as_deref(), Some(known));
        assert_eq!(told(text, None).as_deref(), Some("Session 8 has the lock.\n\nLook again."));
        assert_eq!((told(said(), None), told(Message::paragraph(vec![said()]), None)), (None, None));
        assert_eq!(told("Something else.".into(), None).as_deref(), Some("Something else."));
    }

    #[cfg(not(culprit_browser_catalog))]
    #[test]
    fn a_dynamic_native_key_survives_storage_and_keeps_its_fallback() {
        let key = ["no", "such", "native", "catalog", "key"].join(".");
        let message = Message::catalog(&key, &[]);
        let saved = serde_json::to_string(&message).unwrap();
        let restored: Message = serde_json::from_str(&saved).unwrap();
        assert_eq!(restored, message);
        assert_eq!(restored.render(), key);
    }

    #[cfg(not(culprit_browser_catalog))]
    #[test]
    fn a_plural_goes_by_the_exact_number_also_if_it_got_a_rounded_one() {
        let count = MessageValue::Count(1234.0);
        let message = crate::message!("engine.query_log.statements", n = count.clone(), count = count);
        assert_eq!(
            message,
            crate::message!("engine.query_log.statements", n = 1234, count = MessageValue::Count(1234.0))
        );
        assert!(message.matches_rendering(&message.render()));
    }

    #[cfg(not(culprit_browser_catalog))]
    #[test]
    fn recorded_messages_format_nested_arguments_for_each_reader() {
        let message = crate::message!("engine.query_log.statements", n = 1234, count = MessageValue::Count(1234.0));
        let stored = super::super::scope("en", || serde_json::to_string(&message).unwrap());
        assert!(!stored.contains("statements read"));
        let read: Message = serde_json::from_str(&stored).unwrap();
        let en = super::super::scope("en", || read.render());
        let fr = super::super::scope("fr", || read.render());
        assert!(en.contains("1.2K"), "{en}");
        assert!(fr.contains(if cfg!(feature = "locales") { "1,2K" } else { "1.2K" }), "{fr}");
        assert_eq!(en != fr, cfg!(feature = "locales"));
    }

    #[cfg(not(culprit_browser_catalog))]
    #[test]
    fn keyword_wire_form_is_distinct_from_text_and_unknown_deserialized_keywords_render_other() {
        let kw = MessageValue::keyword("past");
        let text = MessageValue::Text("past".into());
        assert_ne!(serde_json::to_value(&kw).unwrap(), serde_json::to_value(&text).unwrap());
        assert_eq!(serde_json::to_value(&kw).unwrap(), serde_json::json!({"kind": "keyword", "value": "past"}));

        // Deserialized adversarial keywords (SQL injection payload and long string) must never be echoed
        // and must select the `other` branch both on direct render and after redaction.
        let long = "x".repeat(512);
        for payload in ["'; DROP", long.as_str()] {
            let wire = serde_json::json!({
                "kind": "catalog",
                "key": "check.failing_query.title.fails_with",
                "arguments": {
                    "handle": {"kind": "keyword", "value": payload},
                    "tense": {"kind": "keyword", "value": payload},
                    "how_often": {"kind": "keyword", "value": payload},
                    "share": {"kind": "percent", "value": 0.5},
                    "error": {"kind": "engine-error", "value": "secret-error"}
                }
            });
            let mut restored: Message = serde_json::from_value(wire).unwrap();
            let rendered = restored.render();
            assert!(!rendered.contains(payload), "deserialized keyword echoed on render: {rendered}");
            // `tense` fell back to `other` ("fails"), not `past` ("failed").
            assert!(rendered.contains("fails"), "expected `other` branch on render: {rendered}");

            crate::redact::redact_recorded_message(&mut restored, &|_| crate::REDACTED_PLACEHOLDER.to_owned());
            let redacted_wire = serde_json::to_string(&restored).unwrap();
            assert!(!redacted_wire.contains(payload), "deserialized keyword survived redaction: {redacted_wire}");
            assert!(!redacted_wire.contains("secret-error"));
            let redacted = restored.render();
            assert!(!redacted.contains(payload));
            assert!(redacted.contains("fails"), "expected `other` branch after redaction: {redacted}");
        }
    }

    #[cfg(culprit_browser_catalog)]
    #[test]
    fn a_serialized_catalog_message_cannot_supply_a_browser_key() {
        let message = crate::message!("engine.plans.empty");
        let stored = serde_json::to_string(&message).unwrap();
        let error = serde_json::from_str::<Message>(&stored).unwrap_err();
        assert!(error.to_string().contains("browser catalog keys require a checked literal"), "{error}");
    }

    #[cfg(not(culprit_browser_catalog))]
    #[test]
    fn visit_leaves_mut_walks_nested_messages_and_arguments() {
        let nested = Message::catalog(
            "no.such.inner",
            &[("node", MessageValue::Text("node-1".into())), ("error", MessageValue::EngineError("secret err".into()))],
        );
        let mut root = Message::sequence(
            vec![
                Message::from("plain"),
                Message::catalog("no.such.outer", &[("inner", nested.into()), ("count", MessageValue::Count(3.0))]),
            ],
            " ",
        );

        let mut texts = Vec::new();
        let mut args = Vec::new();
        root.visit_leaves_mut(&mut |leaf| match leaf {
            MessageLeafMut::Text(text) => texts.push(text.clone()),
            MessageLeafMut::Argument(name, value) => args.push((name.to_owned(), value.clone())),
        });
        assert_eq!(texts, vec!["plain"]);
        assert_eq!(
            args,
            vec![
                ("count".to_owned(), MessageValue::Count(3.0)),
                ("error".to_owned(), MessageValue::EngineError("secret err".into())),
                ("node".to_owned(), MessageValue::Text("node-1".into())),
            ]
        );

        root.visit_leaves_mut(&mut |leaf| match leaf {
            MessageLeafMut::Text(text) => *text = format!("masked:{text}"),
            MessageLeafMut::Argument("node", MessageValue::Text(text)) => *text = "masked-node".into(),
            MessageLeafMut::Argument(_, MessageValue::EngineError(text)) => *text = "[redacted]".into(),
            MessageLeafMut::Argument(_, _) => {}
        });
        let mut after_texts = Vec::new();
        let mut after_args = Vec::new();
        root.visit_leaves_mut(&mut |leaf| match leaf {
            MessageLeafMut::Text(text) => after_texts.push(text.clone()),
            MessageLeafMut::Argument(name, value) => after_args.push((name.to_owned(), value.clone())),
        });
        assert_eq!(after_texts, vec!["masked:plain"]);
        assert_eq!(
            after_args,
            vec![
                ("count".to_owned(), MessageValue::Count(3.0)),
                ("error".to_owned(), MessageValue::EngineError("[redacted]".into())),
                ("node".to_owned(), MessageValue::Text("masked-node".into())),
            ]
        );
    }
}
