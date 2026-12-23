//! Recipes for wording written as plain text.
//!
//! A check words its finding with `t!` and the `format` functions, which return finished text. During a recording they
//! return a token instead, and the recording turns text built from tokens back into a typed [`Message`]. What a catalog
//! or a formatter wrote stays a recipe. Everything else becomes a text argument, which is private unless something
//! proves otherwise.
//!
//! The tokens never leave the recording. A recipe counts only when it renders exactly as the text the same code wrote
//! without a recording, so wording that measures, compares or cuts a token has no recipe, and sharing withholds it.

use std::cell::RefCell;

use super::{Message, MessageValue};

// Unicode noncharacters. A database value that contains them can only cost its own text its recipe.
const OPEN: char = '\u{FDD0}';
const CLOSE: char = '\u{FDD1}';

/// Every separator a recipe may join messages with, the widest first.
const SEPARATORS: [&str; 8] = ["\n\n", "\n", " · ", "; ", ": ", ", ", " ", ""];

thread_local! {
    static PARTS: RefCell<Option<Vec<MessageValue>>> = const { RefCell::new(None) };
}

/// The parts one recorded piece of wording was made of.
pub struct Recording(Vec<MessageValue>);

/// Run `word` with tokens in place of the text it would otherwise get, and keep what each token stands for.
pub fn record<T>(word: impl FnOnce() -> T) -> (T, Recording) {
    let outer = Paused(PARTS.replace(Some(Vec::new())));
    let words = word();
    let parts = PARTS.take().unwrap_or_default();
    drop(outer);
    (words, Recording(parts))
}

/// The recipe of what `word` writes, or its plain text when it did not all come from a catalog.
pub fn recipe(word: impl Fn() -> String) -> Message {
    paused(|| {
        let text = word();
        let (recorded, recording) = record(&word);
        recording.message(&recorded, &text).unwrap_or(Message::Text { text })
    })
}

impl Recording {
    /// The recipe of recorded wording, when it reads exactly as `text`, what the same code wrote without a recording.
    pub fn message(&self, recorded: &str, text: &str) -> Option<Message> {
        match self.value(recorded, text)? {
            MessageValue::Message(message) => Some(*message),
            _ => None,
        }
    }

    /// As [`Self::message`], for text that may be one measurement on its own.
    pub fn value(&self, recorded: &str, text: &str) -> Option<MessageValue> {
        Some(resolve(&self.0, recorded)).filter(|value| value.matches_rendering(text))
    }
}

/// Run `f` as if nothing were recorded, for code that compares or sorts text while wording is recorded.
pub fn paused<T>(f: impl FnOnce() -> T) -> T {
    let _outer = Paused(PARTS.take());
    f()
}

/// Text with a token's marks in it holds a database value that nothing can tell from a token.
pub(super) fn holds_a_token(text: &str) -> bool {
    text.contains([OPEN, CLOSE])
}

/// Puts back the recording it holds, also when the code in between panics.
struct Paused(Option<Vec<MessageValue>>);

impl Drop for Paused {
    fn drop(&mut self) {
        PARTS.set(self.0.take());
    }
}

/// A token for `value` while a recording is on.
pub(crate) fn token(value: impl FnOnce() -> MessageValue) -> Option<String> {
    token_from(|_| value())
}

/// `value` reads earlier parts with the recording paused, so what it renders is plain text.
fn token_from(value: impl FnOnce(&[MessageValue]) -> MessageValue) -> Option<String> {
    let mut paused = Paused(PARTS.take());
    let parts = paused.0.as_mut()?;
    let value = value(parts);
    // Equal parts share a token, so wording that compares two of them decides as it would without a recording.
    let index = parts.iter().position(|part| *part == value).unwrap_or_else(|| {
        parts.push(value);
        parts.len() - 1
    });
    Some(format!("{OPEN}{index}{CLOSE}"))
}

/// A token for a message that already is a recipe, whose arguments may hold tokens of their own.
pub(super) fn recipe_token(message: &Message) -> Option<String> {
    token_from(|parts| settle(parts, message.clone()).into())
}

/// A token for a catalog message and the arguments `t!` was given.
#[cfg(not(culprit_browser_catalog))]
pub(super) fn message_token(key: super::CatalogKey<'_>, arguments: &[(&str, super::Arg)]) -> Option<String> {
    token_from(|parts| {
        let value = |argument: &super::Arg| match argument {
            super::Arg::Number(number) => MessageValue::Number(*number),
            super::Arg::Text(text) => resolve(parts, text),
        };
        // Checks that pick one of several sentences hand each the same arguments.
        let used = super::english_argument_names(super::catalog_key_text(key)).unwrap_or_default();
        let arguments = arguments.iter().filter(|(name, _)| used.contains(*name));
        let arguments: Vec<_> = arguments.map(|(name, argument)| (*name, value(argument))).collect();
        Message::catalog(key, &arguments).into()
    })
}

/// Put the parts behind their tokens anywhere in `message`.
fn settle(parts: &[MessageValue], mut message: Message) -> Message {
    if let Some((_, arguments)) = message.as_catalog_mut() {
        for value in arguments.values_mut() {
            *value = match std::mem::replace(value, MessageValue::Number(0.0)) {
                MessageValue::Text(text) => resolve(parts, &text),
                MessageValue::Message(message) => settle(parts, *message).into(),
                typed => typed,
            };
        }
        return message;
    }
    match message {
        Message::Text { text } => match resolve(parts, &text) {
            MessageValue::Message(message) => *message,
            _ => Message::Text { text },
        },
        Message::Sequence { messages, separator } => Message::Sequence {
            messages: messages.into_iter().map(|message| settle(parts, message)).collect(),
            separator,
        },
        catalog => catalog,
    }
}

fn resolve(parts: &[MessageValue], text: &str) -> MessageValue {
    let Some(pieces) = split(parts, text) else { return MessageValue::Text(text.to_owned()) };
    if let [Piece::Part(only)] = pieces.as_slice() {
        return (*only).clone();
    }
    match sequence(&pieces) {
        Some(message) => message.into(),
        None => MessageValue::Text(pieces.iter().map(Piece::render).collect()),
    }
}

enum Piece<'a> {
    Part(&'a MessageValue),
    Text(&'a str),
}

impl Piece<'_> {
    fn render(&self) -> String {
        match self {
            Self::Part(part) => part.render_text(),
            Self::Text(text) => (*text).to_owned(),
        }
    }
}

/// The parts and the text between them, or nothing when there are no parts.
fn split<'a>(parts: &'a [MessageValue], text: &'a str) -> Option<Vec<Piece<'a>>> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once(OPEN) {
        let (index, after) = after.split_once(CLOSE)?;
        if !before.is_empty() {
            pieces.push(Piece::Text(before));
        }
        pieces.push(Piece::Part(parts.get(index.parse::<usize>().ok()?)?));
        rest = after;
    }
    if !rest.is_empty() {
        pieces.push(Piece::Text(rest));
    }
    pieces.iter().any(|piece| matches!(piece, Piece::Part(_))).then_some(pieces)
}

/// Whole messages with only closed punctuation between them.
fn sequence(pieces: &[Piece<'_>]) -> Option<Message> {
    if let [Piece::Part(MessageValue::Message(message))] = pieces {
        return Some((**message).clone());
    }
    let adjacent = |at: usize| matches!(pieces[at - 1..=at], [Piece::Part(_), Piece::Part(_)]);
    let separator = SEPARATORS.into_iter().find(|separator| match *separator {
        "" => (1..pieces.len()).any(adjacent),
        text => pieces.iter().any(|piece| matches!(piece, Piece::Text(between) if *between == text)),
    })?;
    let mut messages = Vec::new();
    let mut start = 0;
    for at in 0..=pieces.len() {
        let splits = match pieces.get(at) {
            None => true,
            Some(_) if separator.is_empty() => at > 0 && adjacent(at),
            Some(piece) => matches!(piece, Piece::Text(between) if *between == separator),
        };
        if splits {
            // Nothing before the first separator or after the last one is no whole message.
            messages.push(sequence(pieces.get(start..at)?)?);
            start = at + usize::from(!separator.is_empty());
        }
    }
    Some(Message::sequence(messages, separator))
}

#[cfg(all(test, not(culprit_browser_catalog)))]
mod tests {
    use super::*;
    use crate::{format, message, t};

    fn recipe(word: impl Fn() -> String) -> Option<Message> {
        Some(super::recipe(word)).filter(Message::is_catalog_message)
    }

    #[test]
    fn plain_wording_yields_the_recipe_its_message_would_have() {
        let private = "orders-literal-873156";
        let word = || t!("common.list.pair", first = private, last = format::percent(0.42));
        let expected = message!("common.list.pair", first = private, last = MessageValue::Percent(0.42));
        assert_eq!(recipe(word), Some(expected.clone()));
        let nested = || t!("common.list.pair", first = word(), last = format::bytes(2048.0));
        assert_eq!(
            recipe(nested),
            Some(message!("common.list.pair", first = expected.clone(), last = MessageValue::Bytes(2048.0)))
        );
        let mixed = || message!("common.list.pair", first = word(), last = "x").render();
        assert_eq!(recipe(mixed), Some(message!("common.list.pair", first = expected.clone(), last = "x")));
        let sentences = || [word(), word()].join(" ");
        assert_eq!(recipe(sentences), Some(Message::paragraph(vec![expected.clone(), expected])));
    }

    #[test]
    fn an_argument_the_sentence_does_not_use_is_no_part_of_its_recipe() {
        let arguments = [("first", "a".into()), ("last", "b".into()), ("spare", "orders-literal-873156".into())];
        let word = || crate::i18n::t(crate::catalog_key!("common.list.pair"), &arguments);
        assert_eq!(recipe(word), Some(message!("common.list.pair", first = "a", last = "b")));
    }

    #[test]
    fn a_text_that_equals_a_number_beside_it_stays_text() {
        let word = |count: String, names: &str| t!("cli.findings.locked", n = 3, count = count, names = names);
        let count = MessageValue::Digits("3".into());
        assert_eq!(
            recipe(|| word(format::digits("3".into()), "3")),
            Some(message!("cli.findings.locked", n = 3, count = count, names = "3"))
        );
        assert_eq!(
            recipe(|| word("3".into(), "3")),
            Some(message!("cli.findings.locked", n = 3, count = "3", names = "3"))
        );
    }

    #[test]
    fn wording_that_is_not_wholly_from_a_catalog_has_no_recipe() {
        let word = || t!("common.list.pair", first = "a", last = "b");
        assert_eq!(recipe(|| "a and b".into()), None);
        assert_eq!(recipe(|| format!("{} literal-873156", word())), None);
        assert_eq!(recipe(|| format!("{} - {}", word(), word())), None);
    }

    #[test]
    fn a_separator_with_nothing_on_one_side_has_no_recipe() {
        let word = || t!("common.list.pair", first = "a", last = "b");
        for separator in SEPARATORS.into_iter().filter(|separator| !separator.is_empty()) {
            assert_eq!(recipe(|| format!("{separator}{}", word())), None, "{separator:?}");
            assert_eq!(recipe(|| format!("{}{separator}", word())), None, "{separator:?}");
        }
        for doubled in ["; ; ", ", , ", "  "] {
            assert_eq!(recipe(|| format!("{}{doubled}{}", word(), word())), None, "{doubled:?}");
        }
    }

    #[test]
    fn wording_that_edits_or_measures_a_formatted_text_has_no_recipe() {
        let word = || t!("common.list.pair", first = "a", last = "b");
        assert_eq!(recipe(|| word().to_uppercase()), None);
        assert_eq!(recipe(|| word().chars().take(1).collect()), None);
        assert_eq!(recipe(|| word().split_once(' ').map_or_else(String::new, |(first, _)| first.into())), None);
        let measured = || t!("common.list.pair", first = "orders-literal-873156", last = "b");
        assert_eq!(recipe(|| if measured().len() > 20 { measured() } else { format::percent(0.5) }), None);
        let compared = || if format::percent(0.42) == format::percent(0.42) { word() } else { String::new() };
        assert!(recipe(compared).is_some());
    }

    #[test]
    fn a_database_value_that_looks_like_a_token_never_becomes_one() {
        let word = || t!("common.list.pair", first = "a", last = "b");
        for forged in [format!("{OPEN}0{CLOSE}"), OPEN.to_string(), CLOSE.to_string(), format!("{OPEN}99{CLOSE}")] {
            assert_eq!(recipe(|| [word(), forged.clone()].concat()), None);
            assert_eq!(recipe(|| t!("common.list.pair", first = &forged, last = word())), None);
            assert_eq!(recipe(|| message!("common.list.pair", first = &forged, last = word()).render()), None);
        }
    }

    #[test]
    fn a_recording_inside_another_keeps_its_own_tokens() {
        let inner = || t!("common.list.pair", first = "a", last = "b");
        let outer = || t!("common.list.pair", first = super::recipe(inner).render(), last = format::bytes(2048.0));
        let expected = message!("common.list.pair", first = recipe(inner).unwrap(), last = MessageValue::Bytes(2048.0));
        assert_eq!(recipe(outer), Some(expected));
    }

    #[test]
    fn a_recording_ends_with_its_wording_even_when_that_panics() {
        let plain = t!("common.list.pair", first = "a", last = "b");
        for nested in [false, true] {
            let outcome = std::panic::catch_unwind(|| {
                record(|| {
                    if nested { record(|| -> String { panic!("wording failed") }).0 } else { panic!("wording failed") }
                })
            });
            assert!(outcome.is_err());
            assert_eq!(t!("common.list.pair", first = "a", last = "b"), plain);
        }
    }

    #[test]
    fn no_shipped_message_holds_the_marks_of_a_token() {
        for language in crate::i18n::languages() {
            for key in language.keys() {
                assert!(!language.message(key).unwrap().contains([OPEN, CLOSE]), "{} {key}", language.code);
            }
        }
    }
}
