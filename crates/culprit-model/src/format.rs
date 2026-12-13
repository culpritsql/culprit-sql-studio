//! Human formatting shared by checks (for finding prose) and the CLI, in the current language
//! ([`crate::i18n::current`]): its decimal separator, and its words for units, lists and dates (`common.*` messages).
//! Numbers keep the digits they have always had otherwise (no thousands separator: "1277 days", "1023 KB"), so English
//! reads as it always has. The UI formats from raw values.

use crate::i18n::{self, Arg, CatalogKey};
use crate::{catalog_key, t};

mod preview;
pub use preview::{TextPreview, escaped_preview, text_excerpt};

/// `fixed`, a number as Rust's formatting writes it ("9.5", "-12"), in the current language's decimal separator.
pub fn digits(fixed: String) -> String {
    let lang = i18n::current();
    if lang.decimal == "." { fixed } else { fixed.replace('.', &lang.decimal) }
}

/// [`digits`] without a trailing ".0" ("5.0" is "5").
fn digits_whole(fixed: String) -> String {
    digits(fixed.strip_suffix(".0").map(str::to_string).unwrap_or(fixed))
}

/// Storage averages use whole microseconds below a millisecond; generic elapsed durations keep their own precision.
/// Positive sub-microsecond averages remain visible. Rounding to a whole millisecond crosses into that unit.
pub fn storage_latency(ms: f64) -> String {
    if !ms.is_finite() || ms <= 0.0 {
        return duration(0.0);
    }
    if ms < 1.0 {
        let micros = (ms * 1_000.0).round().max(1.0);
        return if micros < 1_000.0 {
            t!("common.duration.us", n = digits(format!("{micros:.0}")))
        } else {
            duration(1.0)
        };
    }
    duration(ms)
}

pub fn duration(ms: f64) -> String {
    if !ms.is_finite() {
        return t!("common.duration.ms", n = "0");
    }
    let ms = ms.max(0.0);
    // Nothing measured reads as 0 ms; cache-fast work in microseconds, as the app shows it ("3 µs", not "0.00 ms").
    if ms == 0.0 {
        return t!("common.duration.ms", n = "0");
    }
    if ms < 0.01 {
        return t!("common.duration.us", n = digits(format!("{:.0}", (ms * 1_000.0).max(1.0))));
    }
    if ms < 1.0 {
        return t!("common.duration.ms", n = digits(format!("{:.2}", ms)));
    }
    // A tenth under 10 ms: rounding 2.59 ms to "3 ms" is off by 16%. A whole number reads without its ".0", and one
    // that rounds up to 10 reads as 10 ms.
    if ms < 9.95 {
        return t!("common.duration.ms", n = digits_whole(format!("{ms:.1}")));
    }
    if ms < 1_000.0 {
        return t!("common.duration.ms", n = digits(format!("{:.0}", ms)));
    }
    let s = ms / 1_000.0;
    if s < 60.0 {
        return t!("common.duration.s", n = digits(format!("{:.1}", s)));
    }
    let m = s / 60.0;
    if m < 60.0 {
        return t!("common.duration.min", n = format!("{:.0}", m));
    }
    let h = m / 60.0;
    if h < 48.0 {
        let whole = h.floor();
        let minutes = ((h - whole) * 60.0).round();
        if minutes >= 1.0 {
            return t!("common.duration.h_min", h = format!("{whole:.0}"), min = format!("{minutes:.0}"));
        }
        return t!("common.duration.h", n = format!("{whole:.0}"));
    }
    t!("common.duration.days", n = digits(format!("{:.1}", h / 24.0)))
}

/// The days [`days_counted`] says, as a number: a tenth under 10, whole days from 10 on, never more than were.
fn counted_days(days: f64) -> f64 {
    // A hair under a whole number from adding hours is that number.
    let days = days + 1e-9;
    if days < 10.0 { (days * 10.0).floor() / 10.0 } else { days.floor() }
}

/// Days counted, never more than were: a tenth under 10 (9.51 days are "9.5", not "10"), whole days from 10 on.
pub fn days_counted(days: f64) -> String {
    if !days.is_finite() {
        return "0".to_string();
    }
    let counted = counted_days(days);
    if days + 1e-9 < 10.0 { digits_whole(format!("{counted:.1}")) } else { digits(format!("{counted}")) }
}

/// A span of days as a metric says it: [`days_counted`] ("9.5 days", "1 day"), and under a day the hours and minutes
/// [`duration`] gives ("9 h 36 min"), never "0 days".
pub fn days(days: f64) -> String {
    if days < 1.0 {
        return duration(days.max(0.0) * 86_400_000.0);
    }
    let count = if days.is_finite() { counted_days(days) } else { 0.0 };
    t!("common.days", count = count, n = days_counted(days))
}

/// Seconds since the epoch for an RFC 3339 or query-log timestamp (UTC offsets honoured).
pub fn epoch_seconds(text: &str) -> Option<f64> {
    let dt = timestamp(text)?;
    Some(dt.timestamp() as f64 + f64::from(dt.timestamp_subsec_nanos()) / 1_000_000_000.0)
}

pub(crate) fn timestamp(text: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    use chrono::Datelike;
    let t = text.trim();
    let dt = if let Ok(dt) = crate::parse_utc_instant(t) { dt } else { parse_log_timestamp(t)? };
    if !(1..=9999).contains(&dt.year()) {
        return None;
    }
    Some(dt)
}

fn parse_log_timestamp(text: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    use chrono::{DateTime, NaiveDateTime, Utc};
    const MAX_STAMP_BYTES: usize = 64;
    if text.len() > MAX_STAMP_BYTES {
        return None;
    }
    if let Some(stem) = text.strip_suffix(" UTC").or_else(|| text.strip_suffix(" Z")).or_else(|| text.strip_suffix('Z'))
    {
        for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f"] {
            if let Ok(naive) = NaiveDateTime::parse_from_str(stem.trim_end(), fmt) {
                return Some(naive.and_utc());
            }
        }
    }
    for fmt in
        ["%Y-%m-%d %H:%M:%S%.f %#z", "%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%dT%H:%M:%S%.f %#z", "%Y-%m-%dT%H:%M:%S%.f%#z"]
    {
        if let Ok(dt) = DateTime::parse_from_str(text, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S%.f"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(text, fmt) {
            return Some(naive.and_utc());
        }
    }
    None
}

/// An ISO 8601 UTC timestamp (whole seconds) for seconds since 1970: [`epoch_seconds`] the other way.
pub fn iso_from_epoch(epoch: f64) -> String {
    chrono::DateTime::from_timestamp(epoch.floor() as i64, 0)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

/// "6.2 days" between two timestamps, when both parse and `to` is not earlier.
pub fn age_between(from: &str, to: &str) -> Option<String> {
    let seconds = epoch_seconds(to)? - epoch_seconds(from)?;
    (seconds >= 0.0).then(|| duration(seconds * 1000.0))
}

pub fn bytes(value: f64) -> String {
    // Each unit's message: "{n} KB".
    const UNITS: [CatalogKey<'static>; 5] = [
        catalog_key!("common.bytes.b"),
        catalog_key!("common.bytes.kb"),
        catalog_key!("common.bytes.mb"),
        catalog_key!("common.bytes.gb"),
        catalog_key!("common.bytes.tb"),
    ];
    if !value.is_finite() {
        return t!("common.bytes.b", n = "0");
    }
    let mut v = value.max(0.0);
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    let n = if unit == 0 || v >= 100.0 { format!("{:.0}", v) } else { format!("{:.1}", v) };
    i18n::t(UNITS[unit], &[("n", Arg::Text(digits(n)))])
}

/// Plan estimates show tenths for small samples and whole rows otherwise.
pub fn plan_rows(rows: f64) -> i18n::MessageValue {
    let shown = if rows >= 10.0 { rows.round() } else { (rows * 10.0).round() / 10.0 };
    i18n::MessageValue::Count(shown)
}

pub fn count(value: f64) -> String {
    if !value.is_finite() {
        return "0".to_string();
    }
    // An empty f64 sum is -0.0; it reads as nothing, not as a negative.
    let value = if value == 0.0 { 0.0 } else { value };
    let v = value.abs();
    // Compact forms keep their suffixes in every language: "1.2K", "1,2K".
    if v >= 1e9 {
        return digits(format!("{:.1}", value / 1e9)) + "B";
    }
    if v >= 1e6 {
        return digits(format!("{:.1}", value / 1e6)) + "M";
    }
    if v >= 1e4 {
        return digits(format!("{:.0}", value / 1e3)) + "K";
    }
    if v >= 1e3 {
        return digits(format!("{:.1}", value / 1e3)) + "K";
    }
    if v >= 100.0 || v.fract() == 0.0 {
        return digits(format!("{:.0}", value));
    }
    digits(format!("{:.1}", value))
}

#[cfg(not(culprit_browser_catalog))]
pub fn database_time_share(ratio: f64) -> String {
    t!("support.impact.share", share = percent(ratio))
}

pub fn percent(ratio: f64) -> String {
    if !ratio.is_finite() {
        return t!("common.percent", n = "0");
    }
    let p = ratio * 100.0;
    if p > 0.0 && p < 1.0 {
        return t!("common.percent.below", n = "1");
    }
    t!("common.percent", n = digits(format!("{:.0}", p)))
}

/// A measured percentage already on a 0–100 scale. Keep low resource use visible, and distinguish a positive
/// measurement below the displayed precision from a recorded zero.
pub fn percent_value(value: f64) -> String {
    if !value.is_finite() {
        return "—".into();
    }
    if value == 0.0 {
        return t!("common.percent", n = "0");
    }
    if value.abs() < 0.01 {
        return if value > 0.0 {
            t!("common.percent.below", n = digits("0.01".into()))
        } else {
            t!("common.percent.above", n = digits("-0.01".into()))
        };
    }
    let text = format!("{value:.2}");
    t!("common.percent", n = digits(text.trim_end_matches('0').trim_end_matches('.').to_string()))
}

/// "3.4×", "710×": how many times larger, written the way the rest of the product writes it.
pub fn factor(value: f64) -> String {
    if !value.is_finite() {
        return t!("common.factor", n = digits("1.0".into()));
    }
    if value >= 100.0 {
        return t!("common.factor", n = count(value));
    }
    t!("common.factor", n = digits(format!("{:.1}", value)))
}

/// "a, b and c": the items as a sentence lists them.
pub fn list(items: &[String]) -> String {
    joined(items, catalog_key!("common.list.pair"))
}

/// "a, b or c": the items as alternatives.
pub fn list_or(items: &[String]) -> String {
    joined(items, catalog_key!("common.list.pair_or"))
}

/// `items` listed with `pair` (the message joining two: "{first} and {last}") for the last two, and
/// `common.list.more` ("{first}, {rest}") for each before them.
fn joined(items: &[String], pair: CatalogKey<'static>) -> String {
    let messages: Vec<_> = items.iter().map(i18n::Message::from).collect();
    i18n::Message::joined_list(&messages, pair).render()
}

/// `[db].[dbo].[orders].[created_at]>=[@P1]` reads as `created_at >= @P1`, and MySQL's `` `shop`.`orders`.`status` ``
/// as `status`; mirrors the UI's shortPredicate. Prose quotes predicates in backtick code spans, so none may be left in.
pub fn predicate(text: &str) -> String {
    let out = last_names(&last_names(text, '[', ']'), '`', '`');
    let out = out.replace('`', "");
    let mut spaced = String::with_capacity(out.len());
    let chars: Vec<char> = out.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let two: String = chars[i..chars.len().min(i + 2)].iter().collect();
        if matches!(two.as_str(), ">=" | "<=" | "<>") {
            spaced.push_str(&format!(" {two} "));
            i += 2;
            continue;
        }
        if matches!(chars[i], '=' | '<' | '>') {
            spaced.push_str(&format!(" {} ", chars[i]));
        } else {
            spaced.push(chars[i]);
        }
        i += 1;
    }
    spaced.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Each chain of quoted names (`[a].[b].[c]`) as its last name (`c`).
fn last_names(text: &str, open: char, close: char) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(open) {
        let raw_prefix = &rest[..start];
        let mut cursor = &rest[start..];
        let mut last = "";
        while let Some(stripped) = cursor.strip_prefix(open) {
            let Some(end) = stripped.find(close) else { break };
            last = &stripped[..end];
            cursor = &stripped[end + close.len_utf8()..];
            match cursor.strip_prefix('.') {
                Some(next) if next.starts_with(open) => cursor = next,
                _ => break,
            }
        }
        // An opening quote that never closes stays as it is.
        if last.is_empty() && cursor.starts_with(open) {
            out.push_str(raw_prefix);
            out.push(open);
            rest = &cursor[open.len_utf8()..];
            continue;
        }
        // The short form keeps the last name. The omitted-qualifier mark in front of that chain is not part of it.
        let prefix = raw_prefix.strip_suffix("….").unwrap_or(raw_prefix);
        out.push_str(prefix);
        out.push_str(last);
        rest = cursor;
    }
    out.push_str(rest);
    out
}

const MONTHS: [CatalogKey<'static>; 12] = [
    catalog_key!("common.month.jan"),
    catalog_key!("common.month.feb"),
    catalog_key!("common.month.mar"),
    catalog_key!("common.month.apr"),
    catalog_key!("common.month.may"),
    catalog_key!("common.month.jun"),
    catalog_key!("common.month.jul"),
    catalog_key!("common.month.aug"),
    catalog_key!("common.month.sep"),
    catalog_key!("common.month.oct"),
    catalog_key!("common.month.nov"),
    catalog_key!("common.month.dec"),
];

fn month_name(month: usize) -> Option<String> {
    let name = *MONTHS.get(month.checked_sub(1)?)?;
    Some(i18n::t(name, &[]))
}

/// "Oct 1" (with the year when it isn't `now`'s): a date as people write it, from an ISO date or timestamp.
pub fn friendly_date(iso: &str, now: &str) -> String {
    let mut parts = iso.get(..10).unwrap_or(iso).split('-');
    let (Some(year), Some(month), Some(day)) = (parts.next(), parts.next(), parts.next()) else {
        return iso.to_string();
    };
    let (Ok(m), Ok(d)) = (month.parse::<usize>(), day.parse::<u32>()) else { return iso.to_string() };
    let Some(month) = month_name(m) else { return iso.to_string() };
    let day = d.to_string();
    if now.get(..4) == Some(year) {
        t!("common.date.month_day", month = month, day = day)
    } else {
        t!("common.date.month_day_year", month = month, day = day, year = year)
    }
}

/// [`friendly_date`] relative to today (UTC).
pub fn friendly_date_today(iso: &str) -> String {
    friendly_date(iso, &chrono::Utc::now().format("%Y-%m-%d").to_string())
}

/// Two moments (ISO 8601) as UTC dates and times: (day, time) of each, "Oct 11" and "13:58".
#[doc(hidden)]
pub fn moments(from: &str, to: &str) -> Option<((String, String), (String, String))> {
    let (a, b) = (crate::format::epoch_seconds(from)?, crate::format::epoch_seconds(to)?);
    let (a, b) = (crate::format::iso_from_epoch(a), crate::format::iso_from_epoch(b));
    let at = |iso: &str| (crate::format::friendly_date(iso, iso), iso.get(11..16).unwrap_or_default().to_string());
    Some((at(&a), at(&b)))
}

/// When runs came, from `from` to `to` (ISO 8601): "on Oct 11 at 13:58 UTC" for one moment, "on Oct 11, 15:51–15:55
/// UTC" within a day, "between Oct 11, 22:10 and Oct 12, 03:10 UTC" across midnight.
pub fn span_when(from: &str, to: &str) -> String {
    let Some(((day_a, time_a), (day_b, time_b))) = moments(from, to) else {
        return crate::t!("model.when.between", from = from, to = to);
    };
    if time_a == time_b && day_a == day_b {
        crate::t!("model.when.at", day = day_a, time = time_a)
    } else if day_a == day_b {
        crate::t!("model.when.within_day", day = day_a, from = time_a, to = time_b)
    } else {
        crate::t!("model.when.across_days", from_day = day_a, from = time_a, to_day = day_b, to = time_b)
    }
}

/// The day ("Oct 9") and the time of day in UTC ("14:00") of an ISO 8601 UTC timestamp, if it has both.
#[cfg(not(culprit_browser_catalog))]
fn day_and_time(iso: &str) -> Option<(String, &str)> {
    let month = month_name(iso.get(5..7)?.parse().ok()?)?;
    let day = iso.get(8..10).and_then(|d| d.parse::<u32>().ok())?;
    let time = iso.get(11..16)?;
    Some((t!("common.date.month_day", month = month, day = day.to_string()), time))
}

/// "Oct 9, 14:00 UTC" from an ISO 8601 UTC timestamp (anything else as it is).
#[cfg(not(culprit_browser_catalog))]
pub fn short_when(iso: &str) -> String {
    match day_and_time(iso) {
        Some((day, time)) => t!("common.date.short_utc", day = day, time = time),
        None => iso.to_string(),
    }
}

/// "on Oct 9 at 14:00 UTC": when something happened, for the end of a sentence.
#[cfg(not(culprit_browser_catalog))]
pub fn when_phrase(iso: &str) -> String {
    match day_and_time(iso) {
        Some((day, time)) => t!("common.date.on_at_utc", day = day, time = time),
        None => t!("common.date.at", when = iso),
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn epoch_round_trips_through_iso() {
        for t in ["1970-01-01T00:00:00Z", "2026-10-15T12:00:01Z", "2000-02-29T23:59:59Z", "2100-03-01T00:00:00Z"] {
            assert_eq!(iso_from_epoch(epoch_seconds(t).unwrap()), t);
        }
        // Rails writes the offset after a space.
        assert_eq!(epoch_seconds("2026-10-15 14:00:01 +0200"), epoch_seconds("2026-10-15T12:00:01Z"));
        assert_eq!(epoch_seconds("2026-10-15 14:30:01 +0230"), epoch_seconds("2026-10-15T12:00:01Z"));
        assert_eq!(epoch_seconds("2026-10-15 14:00:01+02"), epoch_seconds("2026-10-15T12:00:01Z"));
        assert_eq!(epoch_seconds("2026-10-15 12:00:01.123456+00"), epoch_seconds("2026-10-15T12:00:01.123456Z"));
        assert_eq!(epoch_seconds("2026-10-15 12:00:01 UTC"), epoch_seconds("2026-10-15T12:00:01Z"));
        assert_eq!(epoch_seconds("2026-10-15 12:00:05.120"), epoch_seconds("2026-10-15T12:00:05.120Z"));
        assert_eq!(epoch_seconds("2026-02-31T00:00:00Z"), None);
        assert_eq!(epoch_seconds("2026-10-15T24:00:00Z"), None);
    }

    use super::*;

    #[test]
    fn storage_averages_have_one_precision_policy_without_changing_elapsed_durations() {
        for (ms, expected) in [
            (0.0, "0 ms"),
            (-1.0, "0 ms"),
            (f64::NAN, "0 ms"),
            (f64::INFINITY, "0 ms"),
            (f64::NEG_INFINITY, "0 ms"),
            (0.000_000_1, "1 µs"),
            (0.000_5, "1 µs"),
            (0.009, "9 µs"),
            (0.01, "10 µs"),
            (0.099, "99 µs"),
            (0.1, "100 µs"),
            (0.5, "500 µs"),
            (0.999, "999 µs"),
            (0.999_5, "1 ms"),
            (1.0, "1 ms"),
            (1.44, "1.4 ms"),
        ] {
            assert_eq!(storage_latency(ms), expected, "{ms}");
        }
        assert_eq!(duration(0.5), "0.50 ms");
        for (language, expected) in [("en", "1.4 ms"), ("es", "1,4 ms"), ("fr", "1,4 ms"), ("de", "1,4 ms")] {
            i18n::scope(language, || {
                assert_eq!(storage_latency(1.44), expected);
                assert_eq!(storage_latency(0.125), "125 µs");
            });
        }
    }

    #[test]
    fn ages_between_timestamps() {
        assert_eq!(epoch_seconds("1970-01-02T00:00:00Z"), Some(86_400.0));
        assert_eq!(epoch_seconds("2026-10-01T02:00:00+02:00"), epoch_seconds("2026-10-01T00:00:00Z"));
        assert_eq!(age_between("2026-10-01T00:00:00Z", "2026-10-01 06:00:00").as_deref(), Some("6 h"));
        assert_eq!(age_between("2026-10-02T00:00:00Z", "2026-10-01T00:00:00Z"), None);
    }

    #[test]
    fn epoch_seconds_and_age_between_cover_log_formats_bounds_and_rejections() {
        let base = epoch_seconds("2026-10-01T00:00:00Z").unwrap();
        for same in [
            " 2026-10-01T00:00:00Z ",
            "2026-10-01 00:00:00 UTC",
            "2026-10-01 00:00:00 Z",
            "2026-10-01 00:00:00Z",
            "2026-10-01 02:00:00 +0200",
            "2026-10-01 02:00:00+02:00",
            "2026-10-01T02:00:00 +0200",
            "2026-10-01T02:00:00+0200",
            "2026-10-01 00:00:00",
            "2026-10-01T00:00:00",
        ] {
            assert_eq!(epoch_seconds(same), Some(base), "{same}");
        }
        assert_eq!(epoch_seconds("2026-10-01 00:00:00.500 UTC"), Some(base + 0.5));
        assert_eq!(epoch_seconds("2026-10-01T00:00:00.250"), Some(base + 0.25));
        assert!(epoch_seconds("0001-01-01T00:00:00Z").is_some());
        assert!(epoch_seconds("9999-12-31T23:59:59Z").is_some());
        for bad in [
            "",
            "not-a-timestamp",
            "2026-02-30T00:00:00Z",
            "0000-01-01T00:00:00Z",
            &format!("2026-10-01 00:00:00.{} UTC", "0".repeat(50)),
        ] {
            assert_eq!(epoch_seconds(bad), None, "{bad}");
        }
        assert_eq!(age_between("2026-10-01T00:00:00Z", "2026-10-01T00:00:00Z").as_deref(), Some("0 ms"));
        assert_eq!(age_between("2026-10-01T00:00:00Z", "2026-10-01T00:00:00.500Z").as_deref(), Some("500 ms"));
        assert_eq!(age_between("bad", "2026-10-01T00:00:00Z"), None);
        assert_eq!(age_between("2026-10-01T00:00:00Z", "bad"), None);
    }

    #[test]
    fn durations_read_naturally() {
        assert_eq!(duration(0.5), "0.50 ms");
        assert_eq!(duration(250.0), "250 ms");
        assert_eq!(duration(12_300.0), "12.3 s");
        assert_eq!(duration(5.0 * 3_600_000.0 + 20.0 * 60_000.0), "5 h 20 min");
    }

    // The aptabase readings: 2.59 ms read "3 ms" and 1.44 ms "1 ms". Under 10 ms a whole number is off by up to a
    // third, so a tenth stays; a whole value reads without ".0", and from 10 ms whole numbers are close enough.
    #[test]
    fn durations_under_ten_ms_keep_a_tenth() {
        assert_eq!(duration(2.59), "2.6 ms");
        assert_eq!(duration(1.44), "1.4 ms");
        assert_eq!(duration(5.0), "5 ms");
        assert_eq!(duration(1.0), "1 ms");
        assert_eq!(duration(9.97), "10 ms");
        assert_eq!(duration(12.4), "12 ms");
        assert_eq!(duration(0.99), "0.99 ms");
    }

    #[test]
    fn predicates_read_short() {
        assert_eq!(predicate("[shop].[dbo].[orders].[created_at]>=[@P1]"), "created_at >= @P1");
        // A database qualifier already replaced by the placeholder still shortens to the column.
        assert_eq!(predicate("….[orders].[customer_id] as [o].[customer_id]<(?)"), "customer_id as customer_id < (?)");
        assert_eq!(predicate("(customer_id = $1)"), "(customer_id = $1)");
        assert_eq!(predicate("(`shop`.`orders`.`status` = 'open')"), "(status = 'open')");
        assert!(!predicate("`a`.`b` = '`'").contains("`"));
        // A bracket that never closes (inside a value) neither hangs nor loses the text.
        assert_eq!(predicate("[t].[c] = N'a[b'"), "c = N'a[b'");
    }

    #[test]
    fn bytes_and_counts() {
        assert_eq!(bytes(6.1 * 1024.0 * 1024.0 * 1024.0), "6.1 GB");
        assert_eq!(count(18_200_000.0), "18.2M");
        assert_eq!(count(1_234.0), "1.2K");
        // An empty sum of f64 is -0.0.
        assert_eq!(count(std::iter::empty::<f64>().sum()), "0");
        assert_eq!(percent(0.314), "31%");
        assert_eq!(list(&["a".into(), "b".into(), "c".into()]), "a, b and c");
    }

    // The words these helpers write, in English as they have always read.
    #[test]
    fn lists_dates_and_factors_read_as_english_writes_them() {
        let items = |n: usize| ["a", "b", "c", "d"][..n].iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(list(&items(0)), "");
        assert_eq!(list(&items(1)), "a");
        assert_eq!(list(&items(2)), "a and b");
        assert_eq!(list(&items(4)), "a, b, c and d");
        assert_eq!(list_or(&items(3)), "a, b or c");
        assert_eq!(friendly_date("2026-10-01T08:00:00Z", "2026-11-08"), "Oct 1");
        assert_eq!(friendly_date("2025-01-31", "2026-11-08"), "Jan 31, 2025");
        assert_eq!(friendly_date("2025-13-01", "2026-11-08"), "2025-13-01");
        assert_eq!(factor(3.44), "3.4×");
        assert_eq!(factor(710.0), "710×");
        assert_eq!(factor(12_500.0), "12K×");
        assert_eq!(factor(f64::NAN), "1.0×");
        assert_eq!(days(1.0), "1 day");
        assert_eq!(days(f64::INFINITY), "0 days");
        assert_eq!(duration(3.0 * 86_400_000.0), "3.0 days");
        assert_eq!(duration(0.004), "4 µs");
        assert_eq!(duration(f64::NAN), "0 ms");
        assert_eq!(bytes(f64::NAN), "0 B");
        assert_eq!(bytes(1_023.0 * 1024.0), "1023 KB");
        assert_eq!(percent(f64::NAN), "0%");
        assert_eq!(percent(0.005), "<1%");
        assert_eq!(percent_value(-0.004), ">-0.01%");
        assert_eq!(days_counted(1277.4), "1277");
    }

    // French and German write a decimal comma (and group thousands where a message is handed a number). The words
    // around the digits (units, suffixes) are each catalog's own and may change as it is translated, so this checks the
    // digits only: the number a helper writes, read up to its first character that isn't a digit or a separator.
    #[test]
    fn numbers_are_written_in_the_language_s_digits() {
        fn digits_of(text: &str) -> &str {
            let end = text
                .find(|c: char| !(c.is_ascii_digit() || c == ',' || c == '.' || c == '\u{202f}'))
                .unwrap_or(text.len());
            // A separator only counts between digits: French puts the same narrow space before "%".
            text[..end].trim_end_matches([',', '.', '\u{202f}'])
        }
        crate::i18n::scope("fr", || {
            assert_eq!(digits_of(&count(1_234.0)), "1,2");
            assert_eq!(digits_of(&count(18_200_000.0)), "18,2");
            assert_eq!(count(1.6), "1,6");
            assert_eq!(digits_of(&duration(12_300.0)), "12,3");
            assert_eq!(digits_of(&duration(2.59)), "2,6");
            assert_eq!(digits_of(&bytes(6.1 * 1024.0 * 1024.0 * 1024.0)), "6,1");
            assert_eq!(digits_of(&percent_value(0.135)), "0,14");
            assert_eq!(digits_of(&factor(3.44)), "3,4");
            assert_eq!(digits_of(&days(9.51)), "9,5");
            assert_eq!(days_counted(1277.4), "1277");
            let lang = crate::i18n::current();
            assert_eq!(crate::i18n::format_number(1_234_567.5, &lang), "1\u{202f}234\u{202f}567,5");
        });
        crate::i18n::scope("de", || {
            assert_eq!(digits_of(&count(1_234.0)), "1,2");
            assert_eq!(digits_of(&duration(0.5)), "0,50");
            assert_eq!(digits_of(&percent_value(12.5)), "12,5");
            assert_eq!(crate::i18n::format_number(1_234_567.5, &crate::i18n::current()), "1.234.567,5");
        });
        // Outside the scope, English again.
        assert_eq!(count(1_234.0), "1.2K");
    }

    // A staging SQL Server reading: the summary said "9.5 days" and the brief's metric "Counting for: 10 days"; the app
    // said "0 days" where the brief said hours. One rule: never more days than were counted, and hours under a day.
    #[test]
    fn days_say_what_was_counted() {
        assert_eq!(days(9.51), "9.5 days");
        assert_eq!(days(10.9), "10 days");
        assert_eq!(days(1.04), "1 day");
        assert_eq!(days(0.4), "9 h 36 min");
        assert_eq!(days(0.01), "14 min");
        assert_eq!(days(0.0), "0 ms");
        assert_eq!(days_counted(2.999_999_999_9), "3");
    }

    /// Inputs every surface formats: `app/src/lib/format.ts` must read each as this module does. Exact ties (2.5,
    /// 0.125, 12.5%) are among them: Rust rounds them to even, JavaScript's toFixed up.
    const SHARED_CASES: [(&str, &[f64]); 7] = [
        (
            "storage_latency",
            &[-1.0, 0.0, 0.000_000_1, 0.000_5, 0.009, 0.01, 0.099, 0.1, 0.125, 0.5, 0.999, 0.999_5, 1.0, 1.44, 9.95],
        ),
        (
            "duration",
            &[
                0.0,
                0.0004,
                0.004,
                0.0125,
                0.125,
                0.5,
                0.999,
                1.0,
                1.44,
                2.5,
                2.59,
                2.65,
                9.94,
                9.95,
                9.97,
                10.5,
                12.5,
                250.0,
                999.4,
                999.5,
                1_000.0,
                1_250.0,
                12_300.0,
                59_949.0,
                59_950.0,
                60_000.0,
                150_000.0,
                3_570_000.0,
                3_600_000.0,
                5_400_000.0,
                19_200_000.0,
                172_799_000.0,
                172_800_000.0,
                820_800_000.0,
            ],
        ),
        (
            "bytes",
            &[0.0, 0.5, 2.5, 512.0, 1_023.0, 1_024.0, 1_536.0, 2_304.0, 102_400.0, 1_048_576.0, 1.5e9, 6.55e9, 9.7e7],
        ),
        (
            "count",
            &[
                -0.0,
                0.0,
                1.0,
                1.6,
                2.5,
                12.25,
                99.5,
                100.5,
                999.0,
                1_000.0,
                1_234.0,
                1_250.0,
                1_550.0,
                9_999.0,
                10_000.0,
                12_500.0,
                999_999.0,
                1_000_000.0,
                1_250_000.0,
                18_200_000.0,
                2.5e9,
                -1_250.0,
            ],
        ),
        ("percent", &[0.0, 0.001, 0.005, 0.0099, 0.01, 0.125, 0.135, 0.314, 0.5, 0.995, 1.0, 1.005]),
        (
            "percent_value",
            &[
                0.0,
                -0.0,
                0.0001,
                0.004583333,
                0.0099,
                0.01,
                0.02275,
                0.05,
                0.1,
                0.125,
                0.135,
                0.836,
                3.86,
                10.0,
                20.452493,
                99.99,
                100.0,
                -0.004,
                -0.125,
            ],
        ),
        ("days", &[0.0, 0.0007, 0.01, 0.4, 0.99, 1.0, 1.04, 2.96, 9.51, 9.99, 10.0, 10.9, 400.0]),
    ];

    /// What this module writes for each of [`SHARED_CASES`]: the table `format.ts` is checked against.
    fn shared_cases() -> Vec<(&'static str, Vec<(f64, String)>)> {
        SHARED_CASES
            .iter()
            .map(|(name, inputs)| {
                let f: fn(f64) -> String = match *name {
                    "storage_latency" => storage_latency,
                    "duration" => duration,
                    "bytes" => bytes,
                    "count" => count,
                    "percent" => percent,
                    "percent_value" => percent_value,
                    "days" => days,
                    other => panic!("no formatter {other}"),
                };
                (*name, inputs.iter().map(|&v| (v, f(v))).collect())
            })
            .collect()
    }

    // The app formats metrics and figures from raw values; a value must read the same there as in the finding's prose
    // and brief ("2.6 ms" both, not "3 ms" in the app). `cargo test -p culprit-core` writes the cases to
    // app/src/gen/format-cases.json, and `bun run test` runs app/src/lib/format.test.ts over them.
    #[test]
    fn the_app_formats_numbers_as_this_module_does() {
        let cases = shared_cases();
        let said = |name: &str, input: f64| {
            cases
                .iter()
                .find(|(n, _)| *n == name)
                .and_then(|(_, c)| c.iter().find(|(v, _)| *v == input))
                .unwrap()
                .1
                .clone()
        };
        // Ties to even, as Rust's formatting rounds them; the app follows.
        assert_eq!(said("duration", 2.5), "2.5 ms");
        assert_eq!(said("duration", 0.125), "0.12 ms");
        assert_eq!(said("duration", 150_000.0), "2 min");
        assert_eq!(said("count", 12_500.0), "12K");
        assert_eq!(said("percent", 0.125), "12%");
        assert_eq!(said("percent_value", 0.02275), "0.02%");
        assert_eq!(said("percent_value", 0.004583333), "<0.01%");
        assert_eq!(said("percent_value", 0.0), "0%");
        assert_eq!(percent_value(f64::NAN), "—");
        assert_eq!(percent_value(f64::INFINITY), "—");
        assert_eq!(said("days", 0.4), "9 h 36 min");
        if let Ok(dir) = std::env::var("TS_RS_EXPORT_DIR") {
            let map: serde_json::Map<String, serde_json::Value> =
                cases.into_iter().map(|(name, c)| (name.to_string(), serde_json::json!(c))).collect();
            let text = serde_json::to_string_pretty(&map).expect("cases") + "\n";
            std::fs::write(std::path::Path::new(&dir).join("format-cases.json"), text)
                .expect("app/src/gen/format-cases.json");
        }
    }
}
