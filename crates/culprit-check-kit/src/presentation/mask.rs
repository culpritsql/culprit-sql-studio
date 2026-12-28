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

/// Whether a scan ID is only the time of the scan, so it can be shown.
pub fn is_timestamp_scan_id(value: &str) -> bool {
    if is_valid_timestamp(value) {
        return true;
    }
    let bytes = value.as_bytes();
    if !(16..=26).contains(&bytes.len()) || bytes[8] != b'T' || *bytes.last().unwrap() != b'Z' {
        return false;
    }
    if !bytes[..8].iter().chain(&bytes[9..15]).all(u8::is_ascii_digit) {
        return false;
    }
    let fraction = &value[15..value.len() - 1];
    match fraction.as_bytes() {
        [] => {}
        [b'.', b'0'..=b'9', rest @ ..] if rest.iter().all(u8::is_ascii_digit) => {}
        _ => return false,
    }
    let iso = format!(
        "{}-{}-{}T{}:{}:{}{}Z",
        &value[0..4],
        &value[4..6],
        &value[6..8],
        &value[9..11],
        &value[11..13],
        &value[13..15],
        fraction
    );
    is_valid_timestamp(&iso)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::ScanFixture;
    use culprit_model::{SourceId, SourceState, message};

    fn public_copy() -> SqlDisclosure {
        SqlDisclosure::redacted(ScanFixture::healthy().admit().engine())
    }

    #[test]
    fn only_scan_ids_with_a_complete_clock_are_safe_to_show() {
        for id in ["2026-03-08T11:15:29Z", "20260308T111529Z", "20260308T111529.1Z", "20260308T111529.123456789Z"] {
            assert!(is_timestamp_scan_id(id), "{id:?}");
        }
        for id in [
            "",
            "20260229T111529Z",
            "20260308X111529Z",
            "20260308T111529X",
            "20260308T111529.Z",
            "20260308T1115291Z",
            "20260308T111529.x1Z",
            "20260308T111529.1éZ",
            "20260308T111529 Z",
            "20260308T111529.1 Z",
            "20260308T111529.1234567890Z",
            "20260308T111529.secretZ",
            "20260308T11152éZ",
        ] {
            assert!(!is_timestamp_scan_id(id), "{id:?}");
        }
    }

    #[test]
    fn only_a_bounded_measurement_survives_as_a_number() {
        for text in ["0", " -1.02 ", "2,145", "1_000.1", "3 000", "1\u{a0}200", "4\u{202f}500"] {
            assert!(is_exact_measurement(text), "{text:?}");
        }
        assert!(is_exact_measurement(&"1".repeat(39)));
        assert!(!is_exact_measurement(&"1".repeat(40)));
        assert!(is_exact_measurement(&format!("-1{}", " 1".repeat(31))));
        assert!(!is_exact_measurement(&format!("1{}", " 1".repeat(32))));
        for text in ["", "-", "+1", ".1", "1.", "1.2.3", ",1", "1_", "1,,2", "1,.", "1.2,3", "1x2", "９"] {
            assert!(!is_exact_measurement(text), "{text:?}");
        }
    }

    #[test]
    fn source_failures_keep_a_safe_message_and_drop_unstructured_engine_text() {
        let failed = |reason| SourceOutcome {
            source: SourceId::parse("test-source").unwrap(),
            state: SourceState::Unavailable,
            reason: Some(reason),
        };
        let raw = failed(LocalizedText::engine("the database printed private SQL"));
        let masked = mask_source_outcome(&raw, public_copy());
        assert_eq!((masked.state, masked.reason), (SourceState::Unavailable, None));
        let known = failed(message!("collection.invalid_source").into());
        assert_eq!(mask_source_outcome(&known, public_copy()), known);
    }

    #[test]
    fn replication_names_keep_their_context_while_error_text_is_withheld() {
        let show = |key: &str, value: &str| {
            let field = ReplicationField { key: key.into(), label: "status".into(), value: Some(value.into()) };
            mask_replication_field(&field, public_copy()).value.unwrap()
        };
        for key in ["Db", "Replica_Host", "last_error_server"] {
            assert_eq!(show(key, "east password=private"), "east password=…", "{key}");
        }
        assert_eq!(show("last_error", "private SQL"), "…");
        assert_eq!(show("last_error", "1,024.75"), "1,024.75");
        assert_eq!(show("last_error", "123_"), "…");
        for key in ["last_error_at", "last_error_at_local", "status"] {
            assert_eq!(show(key, "yesterday"), "yesterday", "{key}");
        }
    }
}
