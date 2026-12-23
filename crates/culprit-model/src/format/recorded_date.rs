//! Only a parsed instant can supply public date and clock measurements. Unrecognized
//! inputs keep their original text role and pass through the normal disclosure policy.
use super::MONTHS;
use crate::{
    TextSpec,
    i18n::{Message, MessageValue},
    message,
};
use chrono::{DateTime, Datelike, Timelike, Utc};

fn day(at: DateTime<Utc>, with_year: bool) -> Message {
    let month = TextSpec { key: MONTHS[at.month0() as usize], args: &[] }.to_message();
    let day = MessageValue::Digits(at.day().to_string());
    if with_year {
        message!(
            "common.date.month_day_year",
            month = month,
            day = day,
            year = MessageValue::Digits(at.format("%Y").to_string())
        )
    } else {
        message!("common.date.month_day", month = month, day = day)
    }
}

/// A recorded calendar date relative to the year of the scan.
pub fn friendly_date_value(iso: &str, now: &str) -> MessageValue {
    let Ok(at) = crate::parse_utc_instant(iso) else { return iso.into() };
    let same_year = crate::parse_utc_instant(now).is_ok_and(|reference| at.year() == reference.year());
    day(at, !same_year).into()
}

/// [`friendly_date_value`] relative to today (UTC).
pub fn friendly_date_today(iso: &str) -> MessageValue {
    friendly_date_value(iso, &Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

fn day_and_time(iso: &str) -> Option<(Message, Message)> {
    let at = crate::parse_utc_instant(iso).ok()?;
    let time = message!(
        "common.date.hour_minute",
        hour = MessageValue::Digits(format!("{:02}", at.hour())),
        minute = MessageValue::Digits(format!("{:02}", at.minute()))
    );
    Some((day(at, false), time))
}

/// The short UTC date and time as a recorded argument for a finding.
pub fn short_when_value(iso: &str) -> MessageValue {
    match day_and_time(iso) {
        Some((day, time)) => message!("common.date.short_utc", day = day, time = time).into(),
        None => iso.into(),
    }
}

/// "Oct 9, 14:00 UTC" from an ISO 8601 UTC timestamp (anything else as it is).
pub fn short_when(iso: &str) -> String {
    short_when_value(iso).render_text()
}

pub fn when_phrase_message(iso: &str) -> Message {
    match day_and_time(iso) {
        Some((day, time)) => message!("common.date.on_at_utc", day = day, time = time),
        None => message!("common.date.at", when = iso),
    }
}

/// "on Oct 9 at 14:00 UTC" for the end of a sentence.
pub fn when_phrase(iso: &str) -> String {
    when_phrase_message(iso).render()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{REDACTED_PLACEHOLDER, format::friendly_date, i18n, redact, t};

    #[test]
    fn recorded_utc_dates_preserve_each_locales_calendar_and_clock_after_disclosure() {
        let stamp = "2026-10-09T06:07:45.123456789Z";
        let mut short = short_when_value(stamp);
        let mut phrase = when_phrase_message(stamp);
        let mut date = friendly_date_value(stamp, "2027-01-01T00:00:00Z");
        let hide = |_: &str| REDACTED_PLACEHOLDER.to_owned();
        redact::redact_recorded_value(&mut short, &hide);
        redact::redact_recorded_message(&mut phrase, &hide);
        redact::redact_recorded_value(&mut date, &hide);
        for language in i18n::languages() {
            i18n::scope(&language.code, || {
                let day = friendly_date(stamp, stamp);
                assert_eq!(short.render_text(), t!("common.date.short_utc", day = &day, time = "06:07"));
                assert_eq!(phrase.render(), t!("common.date.on_at_utc", day = &day, time = "06:07"));
                assert_eq!(date.render_text(), friendly_date(stamp, "2027-01-01"));
                assert_eq!(short_when("2026-10-09T08:07:45+02:00"), short.render_text());
                assert!(phrase.is_catalog_message());
            });
        }
    }

    #[test]
    fn recorded_dates_use_the_utc_day_and_year_of_both_instants() {
        let now = "2026-01-01T00:15:00+01:00";
        let previous = "2026-01-01T00:10:00+05:30";
        let next = "2025-12-31T23:55:00-03:30";
        for language in i18n::languages() {
            i18n::scope(&language.code, || {
                let utc_now = "2025-12-31T23:15:00Z";
                for (observed, utc) in [(previous, "2025-12-31T18:40:00Z"), (next, "2026-01-01T03:25:00Z")] {
                    assert_eq!(short_when(observed), short_when(utc));
                    assert_eq!(when_phrase(observed), when_phrase(utc));
                    assert_eq!(friendly_date_value(observed, now).render_text(), friendly_date(utc, utc_now));
                }
            });
        }
    }

    #[test]
    fn malformed_date_strings_cannot_supply_trusted_calendar_digits() {
        for private in [
            "2026-02-31T19:58:00Z",
            "2026-10-09T07:61:00Z",
            "2026-10-09T06:07",
            "2026-10-09T06:07:45",
            "2026-10-09T06:07:45+30:00",
            "2026-10-09T06:07:45Z SELECT 873156",
        ] {
            assert_eq!(short_when(private), private);
            assert_eq!(when_phrase(private), t!("common.date.at", when = private));
            let hide = |_: &str| REDACTED_PLACEHOLDER.to_owned();
            for mut value in [short_when_value(private), friendly_date_value(private, private)] {
                assert!(matches!(value, MessageValue::Text(_)));
                redact::redact_recorded_value(&mut value, &hide);
                assert_eq!(value.render_text(), REDACTED_PLACEHOLDER);
            }
            let mut phrase = when_phrase_message(private);
            redact::redact_recorded_message(&mut phrase, &hide);
            assert!(!phrase.render().contains(|c: char| c.is_ascii_digit()));
        }
    }
}
