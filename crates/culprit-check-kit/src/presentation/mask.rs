//! What a reader may see of a text, a source and a field of a report.

use culprit_model::{
    LocalizedText, SourceOutcome,
    disclosure::SqlDisclosure,
    hide_secrets,
    redact::{MAX_VALID_DIGITS, is_valid_timestamp, redact_message_with, shown_argument},
    replication::ReplicationField,
};

/// True when `value` is a bounded ASCII signed integer, decimal, or grouped integer (such as `format::digits`).
///
/// Enforces a strict grammar: optional leading `-`, digits only (1..=39 digits, `<= 64` bytes total),
/// at most one `.` with digits on both sides, and grouping separators only between integer digits
/// (never leading, trailing, consecutive, or after `.`).
pub fn is_exact_measurement(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }
    let body = trimmed.strip_prefix('-').unwrap_or(trimmed);
    let mut digits = 0usize;
    let mut saw_dot = false;
    let mut prev_was_digit = false;
    for ch in body.chars() {
        if ch.is_ascii_digit() {
            digits += 1;
            if digits > MAX_VALID_DIGITS {
                return false;
            }
            prev_was_digit = true;
        } else if ch == '.' && !saw_dot && prev_was_digit {
            saw_dot = true;
            prev_was_digit = false;
        } else if matches!(ch, ',' | '_' | ' ' | '\u{a0}' | '\u{202f}') && !saw_dot && prev_was_digit {
            prev_was_digit = false;
        } else {
            return false;
        }
    }
    digits > 0 && prev_was_digit
}

/// Write the text again from its recipe. One that has none is hidden.
pub fn mask_localized_text(text: &mut LocalizedText, policy: SqlDisclosure) {
    if policy.allows_original() {
        return;
    }
    if text.source().is_none() {
        *text = LocalizedText::engine(policy.opaque(text.text()).to_owned());
        return;
    }
    text.redact(|message| {
        redact_message_with(message, &mut |role, value| {
            shown_argument(role, value, policy.grammar()).unwrap_or_else(|| policy.opaque(value).to_owned())
        });
    });
}

pub fn mask_source_outcome(outcome: &SourceOutcome, policy: SqlDisclosure) -> SourceOutcome {
    if policy.allows_original() {
        return outcome.clone();
    }
    let mut masked = outcome.clone();
    masked.reason = masked.reason.and_then(|mut text| {
        if text.source().is_some() {
            mask_localized_text(&mut text, policy);
            Some(text)
        } else {
            None
        }
    });
    masked
}

/// A field with one of these words in its key names something, also where its text is an error.
const NAMING_KEYS: [&str; 16] = [
    "file",
    "path",
    "host",
    "endpoint",
    "address",
    "server",
    "database",
    "user",
    "login",
    "slot",
    "channel",
    "member",
    "replica",
    "group_name",
    "cluster_name",
    "node_name",
];

pub fn mask_replication_field(field: &ReplicationField, policy: SqlDisclosure) -> ReplicationField {
    if policy.allows_original() {
        return field.clone();
    }
    let mut masked = field.clone();
    if let Some(raw) = masked.value.as_mut()
        && !is_exact_measurement(raw)
        && !is_valid_timestamp(raw)
    {
        let key = masked.key.to_ascii_lowercase();
        let names = key == "db" || NAMING_KEYS.iter().any(|word| key.contains(word));
        if names {
            hide_secrets([raw]);
        } else if key.contains("error") && !key.ends_with("_at") && !key.contains("_at_") {
            *raw = policy.opaque(raw).to_owned();
        }
    }
    masked
}
