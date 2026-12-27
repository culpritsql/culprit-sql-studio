//! Recorded catalog message validation shared by native and browser presentation.

use crate::i18n::{Message, MessageValue};

#[path = "roles.rs"]
mod roles;
pub use roles::{shown_argument, shown_name, shows_argument};

/// Stands for text that a shared copy hides.
pub const REDACTED_PLACEHOLDER: &str = "[redacted]";

/// Names what masking code shares unchanged. Destructure a value without `..` or `_` and pass its public fields
/// here: a new field then stops the build until someone masks it or calls it public.
pub fn public<T>(_: T) {}

/// Whether a text can be what a server calls a state, such as `NOT SYNCHRONIZING` or `idle in transaction (aborted)`.
/// There is no list of them, because a later version has new ones. A text with a quote, a number or another mark can
/// carry a value from a query. Only ask this about a column that holds the server's own words, never about an error.
pub fn is_state_word(text: &str) -> bool {
    text.starts_with(char::is_alphabetic)
        && text.chars().count() <= 64
        && text.chars().all(|c| c.is_alphabetic() || matches!(c, ' ' | '_' | '-' | '(' | ')'))
}

/// Roles of catalog arguments that name something, which a shared report shows. A role belongs to the declared name,
/// independent of how a saved value is represented or rendered.
pub fn names_something(role: &str) -> bool {
    matches!(
        role.to_ascii_lowercase().as_str(),
        "database"
            | "database_name"
            | "db"
            | "member_database"
            | "file"
            | "path"
            | "file_path"
            | "source_log_file"
            | "relay_log_file"
            | "host"
            | "server"
            | "logical_server"
            | "endpoint"
            | "address"
            | "login"
            | "user"
            | "username"
            | "owner"
            | "role"
            | "replica"
            | "member"
            | "channel"
            | "slot"
            | "replication_slot"
            | "node"
            | "node_id"
            | "session"
            | "session_id"
            | "head"
            | "blocker"
            | "process"
            | "id"
            | "gate"
            | "pid"
            | "session_generation"
            | "request_generation"
            | "table"
            | "schema"
            | "index"
            | "parent"
            | "parent_name"
            | "parent_schema"
            | "index_name"
            | "object"
            | "relation"
            | "resource"
            | "job"
            | "job_id"
            | "pool"
            | "holder"
            | "application"
            | "program"
            | "procedure"
            | "native_database_id"
            | "name"
            | "request"
            | "task"
            | "xid"
            | "tables"
            | "indexes"
            | "view"
            | "destination"
            | "event"
            | "family"
            | "mutation"
            | "entry"
            | "record"
            | "counter"
            | "plan"
            | "setting"
            | "wait"
    )
}

/// Closed allow-list of separators permitted on `Message::Sequence` across redaction boundaries.
pub fn is_allowed_sequence_separator(separator: &str) -> bool {
    matches!(separator, "" | " " | ", " | "\n" | "\n\n" | ": " | "; " | " · ")
}

/// Maximum total ASCII digits accepted in [`is_valid_digits`] (matches `u128::MAX` width).
pub const MAX_VALID_DIGITS: usize = 39;

/// True when `raw` is a canonical bounded ASCII signed integer or decimal (`^-?[0-9]+(\.[0-9]+)?$`, <= 39 digits).
pub fn is_valid_digits(raw: &str) -> bool {
    if raw.len() > MAX_VALID_DIGITS + 2 {
        return false;
    }
    let body = raw.strip_prefix('-').unwrap_or(raw);
    if body.is_empty() {
        return false;
    }
    match body.split_once('.') {
        Some((whole, frac)) => {
            !whole.is_empty()
                && !frac.is_empty()
                && whole.len().saturating_add(frac.len()) <= MAX_VALID_DIGITS
                && whole.bytes().all(|b| b.is_ascii_digit())
                && frac.bytes().all(|b| b.is_ascii_digit())
        }
        None => body.len() <= MAX_VALID_DIGITS && body.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// Whether `raw` is a date and time and nothing else, with or without an offset, or the part of one that a
/// sentence shows: the day, the minute or the time of day.
pub fn is_valid_timestamp(raw: &str) -> bool {
    let whole = match raw.len() {
        5 => &format!("2000-01-01T{raw}:00"),
        10 => &format!("{raw}T00:00:00"),
        16 => &format!("{raw}:00"),
        _ => raw,
    };
    crate::time::parse_clock(whole).is_some()
}

/// Shared recursive message redaction walker used by snapshot redaction (`redact_scoped_message`)
/// and presentation masking (`mask_message`), ensuring every entry enforces the same rules at every depth:
/// - Unregistered catalog keys become `Message::Text { text: REDACTED_PLACEHOLDER }`.
/// - Disallowed sequence separators become `" "`.
/// - `MessageValue::Keyword` clamps to `"other"` unless listed in the catalog key's declared `select` branches.
/// - Every non-empty uncataloged `Message::Text` leaf at any depth (direct, in `Sequence`, in `MessageValue::Message`,
///   or via `LocalizedText::engine`) is withheld to [`REDACTED_PLACEHOLDER`].
/// - `MessageValue::EngineError` is withheld to [`REDACTED_PLACEHOLDER`].
/// - `MessageValue::Digits` and `MessageValue::DateSpan` are strictly validated and replaced with
///   [`REDACTED_PLACEHOLDER`] when invalid.
/// - Non-empty `MessageValue::Text` arguments are masked through `mask_arg(arg_name, text)`.
pub fn redact_message_with(message: &mut Message, mask_arg: &mut dyn FnMut(&str, &str) -> String) {
    redact_message_and_errors_with(message, mask_arg, &|_| None);
}

/// As [`redact_message_with`], for an engine whose documented errors have a public label: the label stands in place of
/// the engine's text.
fn redact_message_and_errors_with(
    message: &mut Message,
    mask_arg: &mut dyn FnMut(&str, &str) -> String,
    known_error: &dyn Fn(&str) -> Option<String>,
) {
    use crate::i18n::MessageLeafMut;
    message.redact_leaves_mut(REDACTED_PLACEHOLDER, &mut |leaf| match leaf {
        MessageLeafMut::Text(text) => {
            if !text.is_empty() {
                *text = REDACTED_PLACEHOLDER.into();
            }
        }
        MessageLeafMut::Argument(name, MessageValue::Text(text)) => {
            if !text.is_empty() {
                *text = mask_arg(name, text);
            }
        }
        MessageLeafMut::Argument(_, MessageValue::EngineError(text)) => redact_engine_error(text, known_error),
        MessageLeafMut::Argument(_, value) => redact_recorded_value(value, &|_| REDACTED_PLACEHOLDER.into()),
    });
}

/// Replace an engine's error by its public label. Without one the text can quote a value, so it's withheld.
pub fn redact_engine_error(text: &mut String, known_error: &dyn Fn(&str) -> Option<String>) {
    *text = known_error(text).unwrap_or_else(|| REDACTED_PLACEHOLDER.into());
}

/// Mask finished text by its recipe, and return the recipe of what is left. The fixed words and the measurements stay,
/// and `mask_arg` decides about each text argument by its role. `known_error` gives the public label of an engine's
/// error. Text whose recipe is missing, or doesn't say exactly what the text says, is withheld whole.
pub fn redact_text_with(
    text: &mut String,
    recipe: Option<Message>,
    mask_arg: &mut dyn FnMut(&str, &str) -> String,
    known_error: &dyn Fn(&str) -> Option<String>,
) -> Option<Message> {
    if text.is_empty() {
        return None;
    }
    let Some(mut recipe) = recipe.filter(|recipe| recipe.matches_rendering(text)) else {
        *text = "…".into();
        return None;
    };
    redact_message_and_errors_with(&mut recipe, mask_arg, known_error);
    *text = recipe.render();
    Some(recipe)
}

/// Take the literals out of one text argument of a stored sentence. An argument that names something keeps its name, so a
/// session ID or `slot_2` isn't taken for a value. Text in any other role goes through `hide`.
pub fn redact_argument_values(role: &str, text: &str, hide: impl FnOnce(&str) -> String) -> String {
    if names_something(role) { crate::without_secrets(text).into_owned() } else { hide(text) }
}

/// Take the literals out of a stored sentence: what names something stays, by [`redact_argument_values`]. Text without a
/// recipe goes through `hide` too.
pub fn redact_message_values(message: &mut Message, hide: &impl Fn(&str) -> String) {
    use crate::i18n::MessageLeafMut;
    message.redact_leaves_mut(REDACTED_PLACEHOLDER, &mut |leaf| match leaf {
        MessageLeafMut::Text(text) => *text = hide(text),
        MessageLeafMut::Argument(role, MessageValue::Text(text)) => *text = redact_argument_values(role, text, hide),
        MessageLeafMut::Argument(_, value) => redact_recorded_value(value, hide),
    });
}

/// Redact a recorded catalog message by each argument's declared kind: unregistered catalog keys
/// become `[redacted]`, arbitrary separators are replaced, keywords are clamped to declared select
/// branches, engine error text is withheld, text arguments pass through `redact_text`, nested
/// messages recurse, and validated measurements are kept.
pub fn redact_recorded_message(message: &mut Message, redact_text: &impl Fn(&str) -> String) {
    use crate::i18n::MessageLeafMut;
    message.redact_leaves_mut(REDACTED_PLACEHOLDER, &mut |leaf| match leaf {
        MessageLeafMut::Text(text) => *text = redact_text(text),
        MessageLeafMut::Argument(_, value) => redact_recorded_value(value, redact_text),
    });
}

/// Redact one recorded message argument value by its declared kind.
pub fn redact_recorded_value(value: &mut MessageValue, redact_text: &impl Fn(&str) -> String) {
    match value {
        MessageValue::EngineError(text) => *text = REDACTED_PLACEHOLDER.into(),
        MessageValue::Text(text) => *text = redact_text(text),
        MessageValue::Timestamp(text) => {
            if !is_valid_timestamp(text) {
                *text = REDACTED_PLACEHOLDER.into();
            }
        }
        MessageValue::DateSpan { from, to } => {
            if !is_valid_timestamp(from) {
                *from = REDACTED_PLACEHOLDER.into();
            }
            if !is_valid_timestamp(to) {
                *to = REDACTED_PLACEHOLDER.into();
            }
        }
        MessageValue::Digits(text) => {
            if !is_valid_digits(text) {
                *text = REDACTED_PLACEHOLDER.into();
            }
        }
        MessageValue::Keyword(kw) => kw.clamp_to_other(),
        MessageValue::Word(word) => word.clean(),
        MessageValue::Message(nested) => redact_recorded_message(nested, redact_text),
        MessageValue::Number(_)
        | MessageValue::Count(_)
        | MessageValue::Duration(_)
        | MessageValue::Bytes(_)
        | MessageValue::Percent(_) => {}
    }
}

#[cfg(all(test, not(culprit_browser_catalog)))]
mod tests {
    use super::*;
    use crate::message;

    fn mask(text: &str, recipe: Option<Message>) -> (String, Option<Message>) {
        let mut text = text.to_owned();
        let mut names = |role: &str, value: &str| if role == "first" { value.to_owned() } else { "…".into() };
        let left = redact_text_with(&mut text, recipe, &mut names, &|_| None);
        (text, left)
    }

    #[test]
    fn text_keeps_its_words_and_measurements_and_hides_its_arguments() {
        let recipe = message!("common.list.pair", first = "orders", last = "literal-873156");
        let left = message!("common.list.pair", first = "orders", last = "…");
        assert_eq!(mask("orders and literal-873156", Some(recipe)), ("orders and …".into(), Some(left.clone())));
        assert_eq!(mask("orders and …", Some(left.clone())), ("orders and …".into(), Some(left)));
        assert_eq!(mask("", None), (String::new(), None));
    }

    #[test]
    fn a_stored_argument_is_hidden_by_its_role_and_not_by_its_look() {
        let hide = |_: &str| "?".to_owned();
        for (role, name) in [
            ("session", "61"),
            ("blocker", "61"),
            ("slot", "slot_2"),
            ("table", "orders_2024"),
            ("user", "'app'@'10.0.0.7'"),
        ] {
            assert_eq!(redact_argument_values(role, name, hide), name, "{role}");
        }
        assert_eq!(redact_argument_values("application", "billing;Pwd=pa55", hide), "billing;Pwd=…");
        for role in ["statement", "reason", "value", "an unknown role"] {
            assert_eq!(redact_argument_values(role, "61", hide), "?", "{role}");
        }

        let mut names = message!("common.list.pair", first = "orders", last = "61");
        redact_message_values(&mut names, &hide);
        assert_eq!(names, message!("common.list.pair", first = "?", last = "?"), "a list's place names nothing");
    }

    /// `{members}` can be a list of names or a number, so the argument's word doesn't decide. A name says it by its type.
    #[test]
    fn a_list_of_names_is_shown_under_any_argument() {
        for names in [&["node-2.example.invalid"][..], &["node-2.example.invalid", "node-3", "node-4"]] {
            for list in [MessageValue::names(names), MessageValue::names_or(names)] {
                let said = message!("collection.index_reads.unknown_members", members = list);
                let (mut stored, mut shared) = (said.clone(), said.clone());
                redact_message_values(&mut stored, &|_| "?".to_owned());
                redact_message_with(&mut shared, &mut |_, _| "?".to_owned());
                assert_eq!((stored, shared), (said.clone(), said));
            }
        }
    }

    /// `Session {blocker}` can't have a value there. A role that isn't a name would hide the number of the session, and the
    /// saved answer would blame session "?".
    #[test]
    fn no_sentence_names_a_client_under_a_role_that_hides_it() {
        const BEFORE: [&str; 9] =
            ["session", "login", "user", "application", "host", "process", "backend", "transaction", "program"];
        let english = crate::i18n::english();
        let mut seen = 0;
        for key in english.keys() {
            let kinds = crate::i18n::argument_kinds(english.message(key).unwrap()).unwrap();
            // Without what stands around it: a branch of a choice can have the same name as a client.
            let sentence = english.message(key).unwrap().to_lowercase();
            for role in
                kinds.keys().filter(|role| BEFORE.iter().any(|word| sentence.contains(&format!("{word} {{{role}}}"))))
            {
                assert!(names_something(role), "{key} hides who {role} is");
                seen += 1;
            }
        }
        assert!(seen > 100, "only {seen} sentences name a client");
    }

    #[test]
    fn text_without_a_true_recipe_is_withheld_whole() {
        let recipe = || message!("common.list.pair", first = "orders", last = "b");
        let withheld = || ("…".to_owned(), None);
        assert_eq!(mask("orders and b", None), withheld());
        assert_eq!(mask("orders and literal-873156", Some(recipe())), withheld());
        assert_eq!(mask("orders and b", Some("orders and b".into())), withheld());
        let mut extra = recipe();
        extra.as_catalog_mut().unwrap().1.insert("unused".into(), "literal-873156".into());
        assert_eq!(mask("orders and b", Some(extra)), withheld());
        for mark in ['\u{FDD0}', '\u{FDD1}'] {
            let value = format!("{mark}0");
            let recipe = message!("common.list.pair", first = value.as_str(), last = "b");
            assert_eq!(mask(&recipe.render(), Some(recipe)), withheld());
        }
    }

    #[test]
    fn the_items_of_a_list_have_the_role_of_the_argument_they_fill() {
        let names: Vec<_> = ["a", "b", "c", "d"].map(String::from).into();
        let mut seen = Vec::new();
        let mut message = message!("common.list.pair", first = MessageValue::list(&names), last = "e");
        redact_message_with(&mut message, &mut |role, value| {
            seen.push(format!("{role} {value}"));
            value.to_owned()
        });
        assert_eq!(seen, ["first a", "first b", "first c", "first d", "last e"]);
    }

    #[test]
    fn a_public_plan_operator_keeps_its_number_and_loses_the_parameter() {
        let operator_id = "731204";
        let current = message!(
            "insight.parameter_context.access",
            operator_id = MessageValue::Digits(operator_id.into()),
            parameter = "@tenant"
        );
        let sentence = current.render();
        assert!(current.matches_rendering(&sentence));
        assert!(sentence.contains(operator_id));
        let mut public = current;
        redact_recorded_message(&mut public, &|_| REDACTED_PLACEHOLDER.into());
        assert!(public.matches_rendering(&public.render()));
        assert!(public.render().contains(operator_id));
        assert!(!public.render().contains("@tenant"));
    }
}
