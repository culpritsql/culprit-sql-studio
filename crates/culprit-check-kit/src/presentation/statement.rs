//! One bounded SQL excerpt and native-unavailability wording for observation output.
use culprit_model::{
    format,
    i18n::Message,
    message,
    plan::{DefinitionPayload, PayloadUnavailable},
    t,
};

use culprit_model::disclosure::SqlDisclosure;
use culprit_model::i18n::MessageValue;
use culprit_model::request_code::{CodeContent, CodePhase, NameLookup, RequestCode};
pub use culprit_model::sql::scanner::bounded_template;
use culprit_model::sql::scanner::template_prefix;
use serde_json::{Value, json};

const HUMAN_PREVIEW_CHARS: usize = 100;

pub fn sql(payload: Option<&DefinitionPayload>) -> String {
    match payload {
        Some(payload @ DefinitionPayload::Available { .. }) => {
            t!("evidence.cli.page_holders.sql", sql = payload_excerpt(payload).unwrap_or_default())
        }
        Some(DefinitionPayload::Unavailable { reason }) => why_missing(*reason).render(),
        None => t!("evidence.cli.page_holders.sql_not_retained"),
    }
}

/// Why a text of the server isn't here.
pub fn why_missing(reason: PayloadUnavailable) -> Message {
    match reason {
        PayloadUnavailable::Missing => message!("evidence.cli.page_holders.sql_missing"),
        PayloadUnavailable::Restricted => message!("evidence.cli.page_holders.sql_restricted"),
        PayloadUnavailable::Encrypted => message!("evidence.cli.page_holders.sql_encrypted"),
        PayloadUnavailable::Oversized => message!("evidence.cli.page_holders.sql_oversized"),
        PayloadUnavailable::RedactionFailed => message!("evidence.cli.page_holders.sql_redaction_failed"),
        PayloadUnavailable::NotCollected => message!("evidence.cli.page_holders.sql_not_collected"),
        PayloadUnavailable::SourceUnavailable => message!("evidence.cli.page_holders.sql_source_unavailable"),
        PayloadUnavailable::KeptInOriginal => message!("evidence.cli.page_holders.sql_in_original"),
        PayloadUnavailable::NotInTime => message!("evidence.cli.page_holders.sql_not_in_time"),
        PayloadUnavailable::BeingChanged => message!("evidence.cli.page_holders.sql_being_changed"),
        PayloadUnavailable::SeveralStatements => message!("evidence.cli.page_holders.sql_several_statements"),
        PayloadUnavailable::SessionMovedOn => message!("evidence.cli.page_holders.sql_session_moved_on"),
        PayloadUnavailable::NotUnderstood => message!("evidence.cli.page_holders.sql_not_understood"),
    }
}

pub fn preview(text: &str) -> String {
    format::escaped_preview(text, HUMAN_PREVIEW_CHARS).text
}

/// The statement by itself, and an ellipsis if its source has cut it.
pub fn payload_excerpt(payload: &DefinitionPayload) -> Option<String> {
    payload.shown_text().map(|text| sql_excerpt(&text))
}

/// Native reports can retain a complete redacted statement without its grammar. Without span boundaries, any
/// shortened version risks exposing part of a name. Keep the complete template, with its line breaks, when it fits.
pub fn sql_excerpt(text: &str) -> String {
    let excerpt = format::terminal_excerpt(text, HUMAN_PREVIEW_CHARS);
    if excerpt.truncated { culprit_model::REDACTED_PLACEHOLDER.to_owned() } else { excerpt.text }
}

pub const PUBLIC_PREVIEW_CHARS: usize = 512;

struct SqlPreview {
    text: String,
    truncated: bool,
}

impl SqlPreview {
    fn bounded(text: &str, limit: usize) -> Self {
        let mut characters = text.chars();
        let text = characters.by_ref().take(limit).collect();
        Self { text, truncated: characters.next().is_some() }
    }

    fn redacted(raw: &str, policy: SqlDisclosure) -> Self {
        let template = policy.sql(raw);
        let prefix = template_prefix(&template, policy.grammar(), PUBLIC_PREVIEW_CHARS);
        Self { truncated: prefix.len() < template.len(), text: prefix.to_owned() }
    }
}

pub fn public_json(payload: &DefinitionPayload) -> Value {
    statement_json(payload, None)
}

pub fn public_json_with(payload: &DefinitionPayload, policy: SqlDisclosure) -> Value {
    statement_json(payload, Some(policy))
}

pub fn statement_json(payload: &DefinitionPayload, policy: Option<SqlDisclosure>) -> Value {
    match payload {
        DefinitionPayload::Available { text, .. } => {
            let preview = match policy {
                Some(policy) if policy.allows_original() => SqlPreview::bounded(text, PUBLIC_PREVIEW_CHARS),
                Some(policy) => SqlPreview::redacted(text, policy),
                None => {
                    let mut preview = SqlPreview::bounded(text, PUBLIC_PREVIEW_CHARS);
                    if preview.truncated {
                        preview.text = culprit_model::REDACTED_PLACEHOLDER.to_owned();
                    }
                    preview
                }
            };
            let mut shown =
                json!({"availability":"available", "preview":preview.text, "preview_truncated":preview.truncated});
            if payload.is_cut() {
                shown["is_cut"] = json!(true);
            }
            shown
        }
        DefinitionPayload::Unavailable { reason } => json!({"availability":"unavailable", "reason":reason}),
    }
}

/// The batch or module of a request without a current statement. Its text never appears under `statement`.
pub fn code_json(code: &RequestCode, policy: Option<SqlDisclosure>) -> Value {
    let phase = code.phase;
    match &code.content {
        CodeContent::Unknown => json!({"phase":phase, "kind":"unknown"}),
        CodeContent::Batch { text } => json!({"phase":phase, "kind":"batch", "text":statement_json(text, policy)}),
        CodeContent::Module { object, name, lookup } => {
            json!({"phase":phase, "kind":"module", "object":object, "name":name, "lookup":lookup})
        }
    }
}

/// Which code a request ran, and if it has no current statement, why. The text of a batch isn't part of the words.
pub fn code_note(code: &RequestCode) -> Message {
    let why = match code.phase {
        CodePhase::Running => None,
        CodePhase::Compiling => Some(message!("view.request_code.compiling")),
        CodePhase::Ended => Some(message!("view.request_code.ended")),
        CodePhase::Unknown => Some(message!("view.request_code.unknown")),
    };
    let mut words = Vec::from_iter(why);
    match &code.content {
        CodeContent::Batch { text } if text.is_available() => words.push(message!("view.request_code.batch")),
        CodeContent::Batch { .. } | CodeContent::Unknown => {}
        CodeContent::Module { name: Some(name), .. } => {
            words.push(message!("view.request_code.module", module = MessageValue::name(name)));
        }
        CodeContent::Module { object, name: None, lookup } => {
            words.push(message!("view.request_code.unnamed_module", object = MessageValue::name(&object.id)));
            words.extend(lookup.as_ref().map(how_to_find_the_name));
        }
    }
    Message::paragraph(words)
}

/// Follows a sentence that says whose name is missing.
pub fn how_to_find_the_name(lookup: &NameLookup) -> Message {
    message!(
        "view.request_code.lookup",
        command = MessageValue::name(&lookup.command),
        permission = MessageValue::name(&lookup.permission)
    )
}

/// The returned text, including a truncation marker, fits the requested character limit.
pub fn bounded_text(value: &str, limit: usize) -> String {
    let preview = SqlPreview::bounded(value, limit);
    let mut text = preview.text;
    if preview.truncated && limit > 0 {
        text.pop();
        text.push('…');
    }
    text
}

#[cfg(test)]
mod tests {
    use culprit_model::{
        Profile, Roster,
        dialect::GrammarProfile,
        plan::{DefinitionPayload, PayloadUnavailable},
        t,
    };

    use super::*;
    use crate::test_support::profile::{ID, PROFILE, base_grammar};

    /// The fixture engine names no statement whose words may be shown, so it hides all of them.
    static GRAMMAR: GrammarProfile = GrammarProfile { redact_template_leads: &["SELECT"], ..base_grammar() };
    static SHOWS_SELECT: Profile = Profile { grammar: &GRAMMAR, ..PROFILE };

    /// A statement with this many characters. Its names are short, because a very long one is masked itself.
    fn statement(length: usize) -> String {
        let names = "a+".repeat(length);
        format!("SELECT {}a", &names[..length - 8])
    }

    #[test]
    fn a_person_reads_a_statement_whole_or_not_at_all() {
        assert_eq!(sql_excerpt(&statement(100)), statement(100));
        assert_eq!(sql_excerpt(&statement(101)), culprit_model::REDACTED_PLACEHOLDER);
    }

    #[test]
    fn a_program_learns_whether_it_has_the_whole_statement() {
        let engine = Roster::new([&SHOWS_SELECT], &[]).unwrap().require(&ID).unwrap();
        let policy = SqlDisclosure::redacted(engine);
        for (length, truncated) in [(512, false), (513, true)] {
            let payload = DefinitionPayload::from_redacted_text(statement(length));
            for answer in [public_json(&payload), public_json_with(&payload, policy)] {
                assert_eq!(answer["preview_truncated"], truncated, "{length}");
                assert_eq!(answer["preview"] == statement(length), !truncated, "{length}");
            }
        }
    }

    #[test]
    fn a_text_that_was_cut_says_so_within_its_limit() {
        assert_eq!(bounded_text("abc", 3), "abc");
        assert_eq!(bounded_text("abcd", 3), "ab…");
        assert_eq!(bounded_text("abcd", 0), "");
    }

    #[test]
    fn an_sql_excerpt_can_be_copied_as_it_is() {
        let payload =
            DefinitionPayload::from_redacted_text("SELECT \"id\"\nFROM orders WHERE note = 'it''s'".to_owned());
        assert_eq!(sql(Some(&payload)), "SQL excerpt: SELECT \"id\"\nFROM orders WHERE note = 'it''s'");
    }

    #[test]
    fn a_text_that_its_server_has_cut_never_looks_whole() {
        let whole = DefinitionPayload::from_redacted_text("SELECT total FROM invo".to_owned());
        assert!(public_json(&whole).get("is_cut").is_none());
        let cut = whole.with_cut(true);
        assert_eq!(sql(Some(&cut)), "SQL excerpt: SELECT total FROM invo…");
        assert_eq!(public_json(&cut)["is_cut"], true);
    }

    #[test]
    fn unavailable_sql_keeps_its_reason_without_an_original_preview() {
        let payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::RedactionFailed };
        assert_eq!(public_json(&payload), json!({"availability": "unavailable", "reason": "redaction-failed"}));
        assert_eq!(sql(Some(&payload)), t!("evidence.cli.page_holders.sql_redaction_failed"));
        assert_ne!(sql(None), sql(Some(&payload)));
    }

    #[test]
    fn sql_that_exists_but_is_not_here_is_never_called_missing() {
        let why = |reason| sql(Some(&DefinitionPayload::Unavailable { reason }));
        assert_eq!(why(PayloadUnavailable::NotInTime), "The server didn't deliver the SQL in time.");
        assert_eq!(
            why(PayloadUnavailable::BeingChanged),
            "The procedure, function or trigger with this SQL is being changed right now, so the server didn't return its text."
        );
        assert_eq!(
            why(PayloadUnavailable::KeptInOriginal),
            "The SQL is too long to be saved here. Its full text is in the original row."
        );
    }
}
