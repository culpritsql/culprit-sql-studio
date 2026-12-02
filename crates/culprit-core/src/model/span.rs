use crate::i18n::{Message, MessageValue};

/// "7 days", "10 hours", "35 minutes": a window's length in words.
pub fn span_words(hours: f64) -> String {
    span_words_message(hours).render()
}

pub fn span_words_message(hours: f64) -> Message {
    span_message(
        hours,
        [
            crate::catalog_key!("model.span.days"),
            crate::catalog_key!("model.span.hours"),
            crate::catalog_key!("model.span.minutes"),
        ],
        &[],
    )
}

/// A window's length as [`span_words`] says it: whole days from 47 hours, whole hours from an hour and a half, whole
/// minutes (at least one) under that.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SpanLength {
    Days(f64),
    Hours(f64),
    Minutes(f64),
}

/// The unit and number [`span_words`] says `hours` in.
pub fn span_length(hours: f64) -> SpanLength {
    if hours >= 47.0 {
        SpanLength::Days((hours / 24.0).round())
    } else if hours >= 1.5 {
        SpanLength::Hours(hours.round())
    } else {
        SpanLength::Minutes((hours * 60.0).round().max(1.0))
    }
}

/// "the last 7 days": a recent window of `hours`, rounded as [`span_words`] rounds it. Each unit is a whole message, never
/// "the last" + a span, so a language can make every word agree with the number ("los últimos 7 días", "las últimas 5
/// horas"); a sentence takes it as its `{window}`.
pub fn last_span(hours: f64) -> String {
    last_span_message(hours).render()
}

pub fn last_span_message(hours: f64) -> Message {
    span_message(
        hours,
        [
            crate::catalog_key!("model.window.last_days"),
            crate::catalog_key!("model.window.last_hours"),
            crate::catalog_key!("model.window.last_minutes"),
        ],
        &[],
    )
}

/// "the 50 minutes the Rails log covers", worded whole per unit as [`last_span`] is.
pub fn log_span(hours: f64, log: &str) -> String {
    log_span_message(hours, log).render()
}

pub fn log_span_message(hours: f64, log: &str) -> Message {
    span_message(
        hours,
        [
            crate::catalog_key!("model.window.log_days"),
            crate::catalog_key!("model.window.log_hours"),
            crate::catalog_key!("model.window.log_minutes"),
        ],
        &[("log", log.into())],
    )
}

/// "the 35 minutes since statistics were reset", worded whole per unit as [`last_span`] is.
pub fn since_reset_span(hours: f64) -> String {
    since_reset_span_message(hours).render()
}

pub fn since_reset_span_message(hours: f64) -> Message {
    span_message(
        hours,
        [
            crate::catalog_key!("model.window.since_reset_days"),
            crate::catalog_key!("model.window.since_reset_hours"),
            crate::catalog_key!("model.window.since_reset_minutes"),
        ],
        &[],
    )
}

fn span_message(hours: f64, keys: [crate::i18n::CatalogKey<'static>; 3], extra: &[(&str, MessageValue)]) -> Message {
    let (key, n) = match span_length(hours) {
        SpanLength::Days(n) => (keys[0], n),
        SpanLength::Hours(n) => (keys[1], n),
        SpanLength::Minutes(n) => (keys[2], n),
    };
    let mut arguments = vec![("n", n.into()), ("count", MessageValue::Digits(n.to_string()))];
    arguments.extend_from_slice(extra);
    Message::catalog(key, &arguments)
}
