//! One bounded escaped SQL excerpt and native-unavailability wording for observation output.
use culprit_core::{
    t,
    telemetry::{DefinitionPayload, PayloadUnavailable},
};

use culprit_model::disclosure::SqlDisclosure;
use culprit_model::sql::scanner::{ScanOptions, scan_spanned};
use serde_json::{Value, json};

const HUMAN_PREVIEW_CHARS: usize = 100;

pub fn sql(payload: Option<&DefinitionPayload>) -> String {
    match payload {
        Some(DefinitionPayload::Available { text, .. }) => {
            t!("evidence.cli.page_holders.sql", sql = sql_excerpt(text))
        }
        Some(DefinitionPayload::Unavailable { reason }) => match reason {
            PayloadUnavailable::Missing => t!("evidence.cli.page_holders.sql_missing"),
            PayloadUnavailable::Restricted => t!("evidence.cli.page_holders.sql_restricted"),
            PayloadUnavailable::Encrypted => t!("evidence.cli.page_holders.sql_encrypted"),
            PayloadUnavailable::Oversized => t!("evidence.cli.page_holders.sql_oversized"),
            PayloadUnavailable::RedactionFailed => t!("evidence.cli.page_holders.sql_redaction_failed"),
            PayloadUnavailable::NotCollected => t!("evidence.cli.page_holders.sql_not_collected"),
            PayloadUnavailable::SourceUnavailable => t!("evidence.cli.page_holders.sql_source_unavailable"),
        },
        None => t!("evidence.cli.page_holders.sql_not_retained"),
    }
}

pub fn preview(text: &str) -> String {
    culprit_core::format::escaped_preview(text, HUMAN_PREVIEW_CHARS).text
}

/// Native reports can retain a complete redacted statement without its grammar. Without span boundaries, any
/// shortened version risks exposing part of a name or an escape. Keep the complete escaped template when it fits.
pub(super) fn sql_excerpt(text: &str) -> String {
    let excerpt = culprit_core::format::escaped_preview(text, HUMAN_PREVIEW_CHARS);
    if excerpt.truncated { culprit_model::REDACTED_PLACEHOLDER.to_owned() } else { excerpt.text }
}

const PUBLIC_PREVIEW_CHARS: usize = 512;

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
        let prefix = template_prefix(&template, policy, PUBLIC_PREVIEW_CHARS);
        Self { truncated: prefix.len() < template.len(), text: prefix.to_owned() }
    }
}

/// A redacted template can only be shortened between tokens of its admitted grammar.
fn template_prefix(template: &str, policy: SqlDisclosure, max_chars: usize) -> &str {
    let Some((limit, _)) = template.char_indices().nth(max_chars) else { return template };
    let mut cut = 0;
    scan_spanned(template, ScanOptions::for_editor(policy.grammar()), |_, end, _| {
        if end > limit {
            return false;
        }
        cut = end;
        true
    });
    template[..cut].trim_end()
}

/// Shorten a projected statement only between complete SQL tokens. The marker counts toward the limit.
pub fn bounded_template(template: &str, policy: SqlDisclosure, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if template.chars().nth(max_chars).is_none() {
        return template.to_owned();
    }
    let complete = template_prefix(template, policy, max_chars - 1);
    format!("{complete}…")
}

pub fn public_json(payload: &DefinitionPayload) -> Value {
    statement_json(payload, None)
}

pub fn public_json_with(payload: &DefinitionPayload, policy: SqlDisclosure) -> Value {
    statement_json(payload, Some(policy))
}

fn statement_json(payload: &DefinitionPayload, policy: Option<SqlDisclosure>) -> Value {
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
            json!({"availability":"available", "preview":preview.text, "preview_truncated":preview.truncated})
        }
        DefinitionPayload::Unavailable { reason } => json!({"availability":"unavailable", "reason":reason}),
    }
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
    use super::*;

    #[test]
    fn a_redacted_sql_preview_ends_between_complete_tokens() {
        let engine = culprit_portable_roster::builtin_roster().require(&culprit_core::engine_ids::MSSQL).unwrap();
        let policy = culprit_model::disclosure::SqlDisclosure::redacted(engine);
        let prefix = format!("SELECT {} FROM", "order_id, ".repeat(48) + "customer_id");
        let text = format!("{prefix} [customer table with a long private suffix] WHERE token='private'");
        assert!(prefix.chars().count() < PUBLIC_PREVIEW_CHARS && text.chars().count() > PUBLIC_PREVIEW_CHARS);
        let payload = DefinitionPayload::from_redacted_text(text);
        let output = public_json_with(&payload, policy);
        assert_eq!(output, json!({"availability":"available","preview":prefix,"preview_truncated":true}));
    }

    #[test]
    fn unavailable_sql_keeps_its_reason_without_an_original_preview() {
        let payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::RedactionFailed };
        assert_eq!(public_json(&payload), json!({"availability": "unavailable", "reason": "redaction-failed"}));
        assert_eq!(sql(Some(&payload)), t!("evidence.cli.page_holders.sql_redaction_failed"));
        assert_ne!(sql(None), sql(Some(&payload)));
    }
}
