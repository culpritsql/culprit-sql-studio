//! Recorded catalog message validation shared by native and browser presentation.

use crate::i18n::{Message, MessageValue};
use crate::{REDACTED_PLACEHOLDER, SensitiveKind};

/// Identity roles shared by catalog arguments and section columns. Roles belong to the
/// declared key, independent of how a saved value is represented or rendered.
pub fn identity_kind_for_key(key: &str) -> Option<SensitiveKind> {
    match key.to_ascii_lowercase().as_str() {
        "database" | "database_name" | "db" | "member_database" => Some(SensitiveKind::DatabaseName),
        "file" | "path" | "file_path" | "source_log_file" | "relay_log_file" => Some(SensitiveKind::FilePath),
        "host" | "server" | "logical_server" | "endpoint" | "address" => Some(SensitiveKind::HostEndpoint),
        "login" | "user" | "username" | "owner" | "role" => Some(SensitiveKind::LoginName),
        "replica" | "member" | "channel" => Some(SensitiveKind::Replica),
        "slot" | "replication_slot" => Some(SensitiveKind::ReplicationSlot),
        "node" | "node_id" => Some(SensitiveKind::Node),
        "session" | "session_id" | "gate" | "pid" => Some(SensitiveKind::SessionId),
        "session_generation" | "request_generation" => Some(SensitiveKind::SessionGeneration),
        "table" | "schema" | "index" | "parent" | "parent_name" | "parent_schema" | "index_name" | "object"
        | "relation" | "resource" | "job" | "job_id" | "pool" | "holder" | "application" | "program" | "procedure"
        | "native_database_id" | "name" | "request" | "task" | "xid" => Some(SensitiveKind::NativeIdentity),
        _ => None,
    }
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

fn parse_ascii_u16(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = 0u16;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u16::from(b - b'0'))?;
    }
    Some(value)
}

fn days_in_month(year: u16, month: u16) -> u16 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// True when calendar/clock components represent a real date and time (supporting leap second `60`).
pub fn is_valid_calendar_clock(year: u16, month: u16, day: u16, hour: u16, minute: u16, second: u16) -> bool {
    (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 60
}

/// True when `raw` is a validated ISO-8601 / RFC-3339 or SQL offset-free timestamp (`YYYY-MM-DD[T ]HH:MM:SS[.f{1..=9}][Z|±HH:MM]`).
pub fn is_valid_timestamp(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if !(19..=35).contains(&bytes.len()) {
        return false;
    }
    if !(bytes[4] == b'-'
        && bytes[7] == b'-'
        && matches!(bytes[10], b'T' | b' ')
        && bytes[13] == b':'
        && bytes[16] == b':')
    {
        return false;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_ascii_u16(&bytes[0..4]),
        parse_ascii_u16(&bytes[5..7]),
        parse_ascii_u16(&bytes[8..10]),
        parse_ascii_u16(&bytes[11..13]),
        parse_ascii_u16(&bytes[14..16]),
        parse_ascii_u16(&bytes[17..19]),
    ) else {
        return false;
    };
    if !is_valid_calendar_clock(year, month, day, hour, minute, second) {
        return false;
    }
    let mut rest = &bytes[19..];
    if let Some(after_dot) = rest.strip_prefix(b".") {
        let frac = after_dot.iter().take_while(|b| b.is_ascii_digit()).count();
        if !(1..=9).contains(&frac) {
            return false;
        }
        rest = &after_dot[frac..];
    }
    if rest.is_empty() || rest == b"Z" {
        return true;
    }
    if rest.len() == 6
        && matches!(rest[0], b'+' | b'-')
        && rest[3] == b':'
        && let (Some(tz_hour), Some(tz_minute)) = (parse_ascii_u16(&rest[1..3]), parse_ascii_u16(&rest[4..6]))
    {
        return tz_hour <= 23 && tz_minute <= 59;
    }
    false
}

/// Shared recursive message redaction walker used by snapshot redaction (`redact_scoped_message`)
/// and presentation masking (`mask_message`), ensuring every entry enforces the same rules at every depth:
/// - Unregistered catalog keys become `Message::Text { text: REDACTED_PLACEHOLDER }`.
/// - Disallowed sequence separators become `" "`.
/// - `MessageValue::Keyword` clamps to `"other"` unless listed in the catalog key's declared `select` branches.
/// - Every non-empty uncataloged `Message::Text` leaf at any depth (direct, in `Sequence`, in `MessageValue::Message`,
///   or via `LocalizedText::raw`) is withheld to [`REDACTED_PLACEHOLDER`].
/// - `MessageValue::EngineError` is withheld to [`REDACTED_PLACEHOLDER`].
/// - `MessageValue::Digits` and `MessageValue::DateSpan` are strictly validated and replaced with
///   [`REDACTED_PLACEHOLDER`] when invalid.
/// - Measurements in identity roles are withheld, including those wrapped in another catalog message.
/// - Non-empty `MessageValue::Text` arguments are masked through `mask_arg(arg_name, text)`.
pub fn redact_message_with(message: &mut Message, mask_arg: &mut dyn FnMut(&str, &str) -> String) {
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
        MessageLeafMut::Argument(_, value) => redact_recorded_value(value, &|_| REDACTED_PLACEHOLDER.into()),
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

    #[test]
    fn public_plan_operators_keep_their_ordinal_and_reject_the_obsolete_node_argument() {
        let operator_id = "731204";
        let current = message!(
            "insight.parameter_context.access",
            operator_id = MessageValue::Digits(operator_id.into()),
            parameter = "@tenant"
        );
        let sentence = current.render();
        assert!(current.matches_rendering(&sentence));
        assert!(sentence.contains(operator_id));
        let mut public = current.clone();
        redact_recorded_message(&mut public, &|_| REDACTED_PLACEHOLDER.into());
        assert!(public.matches_rendering(&public.render()));
        assert!(public.render().contains(operator_id));
        assert!(!public.render().contains("@tenant"));

        let mut obsolete = current;
        let (_, arguments) = obsolete.as_catalog_mut().unwrap();
        let ordinal = arguments.remove("operator_id").unwrap();
        arguments.insert("node".into(), ordinal);
        assert!(!obsolete.is_catalog_message());
        assert!(!obsolete.matches_rendering(&sentence));
        redact_recorded_message(&mut obsolete, &|_| REDACTED_PLACEHOLDER.into());
        assert!(!serde_json::to_string(&obsolete).unwrap().contains(operator_id));
    }

    #[test]
    fn identity_arguments_cannot_borrow_measurement_types_or_nested_recipes() {
        let session = "731204";
        let time = "2026-11-03T08:03:37Z";
        let cases = [
            (session, MessageValue::Digits(session.into())),
            (session, MessageValue::Number(731204.0)),
            (session, MessageValue::Count(731204.0)),
            (session, MessageValue::Bytes(731204.0)),
            (session, MessageValue::Duration(731204.0)),
            (session, MessageValue::Percent(731204.0)),
            (time, MessageValue::Timestamp(time.into())),
            (time, MessageValue::DateSpan { from: time.into(), to: "2026-11-04T08:03:37Z".into() }),
            (session, message!("view.tuning.summary.rows", count = MessageValue::Digits(session.into())).into()),
            (
                session,
                Message::sequence(
                    vec![
                        message!("engine.plans.empty"),
                        message!("engine.query_log.statements", n = 731204, count = MessageValue::Count(731204.0)),
                    ],
                    " ",
                )
                .into(),
            ),
        ];
        for (private, value) in cases {
            let identity = message!("view.session_census.entry.session", session = value.clone());
            let measurement = message!("view.tuning.summary.rows", count = value);
            assert!(identity.is_catalog_message());
            let mut edited = identity.clone();
            edited.replace_text("absent", "ignored");
            assert_eq!(edited, identity);
            for scoped in [false, true] {
                let mut masked = identity.clone();
                let mut public = measurement.clone();
                for message in [&mut masked, &mut public] {
                    if scoped {
                        redact_message_with(message, &mut |_, _| REDACTED_PLACEHOLDER.into());
                    } else {
                        redact_recorded_message(message, &|_| REDACTED_PLACEHOLDER.into());
                    }
                }
                assert_eq!(public, measurement);
                assert!(masked.matches_rendering(&masked.render()));
                assert_eq!(masked, message!("view.session_census.entry.session", session = REDACTED_PLACEHOLDER));
                let wire = serde_json::to_string(&masked).unwrap();
                assert!(!wire.contains(private), "identity survived in {wire}");
                assert!(!masked.render().contains(private));
            }
        }
    }
}
