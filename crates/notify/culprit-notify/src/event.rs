use crate::{AlertCategory, AlertSeverity, AlertTransition, sanitize_text, validate_deep_link};
use culprit_model::{
    Roster,
    sql::{ProseSource, redact_prose_for_grammar, redact_sql_for_grammar},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const MAX_NAME_CHARS: usize = 256;
const MAX_ENVIRONMENT_CHARS: usize = 128;
const MAX_MARKS: usize = 8;
const MAX_TIMESTAMP_CHARS: usize = 64;
const MAX_FIELD_CHARS: usize = 1024;
const MAX_QUERY_CHARS: usize = 2048;

/// Gold-projected fields for a new alert. SQL is redacted when the event is sanitized.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedAlertEvent {
    pub dedup_key: String,
    pub category: AlertCategory,
    pub transition: AlertTransition,
    pub severity: AlertSeverity,
    #[serde(default)]
    pub engine: Option<culprit_model::EngineId>,
    pub resource_alias: String,
    pub database_name: Option<String>,
    pub environment: Option<String>,
    pub headline: String,
    pub summary: String,
    pub culprit_query: Option<String>,
    pub victim_summary: Option<String>,
    pub developer_action: Option<String>,
    pub verification: Option<String>,
    /// Nearby timeline changes (such as `culprit mark` deploy markers). Proximity only, never causal proof.
    #[serde(default)]
    pub proximity_marks: Vec<String>,
    pub observed_at: String,
    pub deep_link: Option<String>,
}

impl RedactedAlertEvent {
    pub(crate) fn opens_tracked_lifecycle(&self) -> bool {
        matches!(
            (self.category, self.transition),
            (AlertCategory::Incident | AlertCategory::HighFinding, AlertTransition::Triggered)
                | (AlertCategory::EvidenceAvailability, AlertTransition::AvailabilityDegraded)
        )
    }

    /// Enforce redaction and text bounds. Withhold SQL and prose when the owner cannot be admitted.
    pub fn sanitized_in(mut self, roster: &Roster) -> SanitizedAlertEvent {
        self.dedup_key = sanitize_correlation_key(self.dedup_key);
        self.database_name = self.database_name.map(|_| culprit_model::REDACTED_PLACEHOLDER.to_owned());
        self.proximity_marks.truncate(MAX_MARKS);
        if let Some(engine) = self.engine.as_ref().and_then(|owner| roster.resolve(owner).ok()) {
            let grammar = engine.grammar();
            self.culprit_query = self.culprit_query.map(|sql| redact_sql_for_grammar(&sql, grammar));
            self.headline = redact_prose_for_grammar(&self.headline, grammar, ProseSource::Product);
            self.summary = redact_prose_for_grammar(&self.summary, grammar, ProseSource::Product);
            self.victim_summary =
                self.victim_summary.map(|text| redact_prose_for_grammar(&text, grammar, ProseSource::Product));
            self.developer_action =
                self.developer_action.map(|text| redact_prose_for_grammar(&text, grammar, ProseSource::Product));
            self.verification =
                self.verification.map(|text| redact_prose_for_grammar(&text, grammar, ProseSource::Product));
            for mark in &mut self.proximity_marks {
                *mark = redact_prose_for_grammar(mark, grammar, ProseSource::User);
            }
        } else {
            self.culprit_query = None;
            self.headline.clear();
            self.summary.clear();
            self.victim_summary = None;
            self.developer_action = None;
            self.verification = None;
            self.proximity_marks.clear();
        }
        self.deep_link = self.deep_link.as_deref().and_then(validate_deep_link);
        for (text, limit) in self.bounded_fields() {
            *text = sanitize_text(text, limit);
        }
        SanitizedAlertEvent(Arc::new(self))
    }

    pub(crate) fn restore_from_journal(
        mut self,
        _decoder: &crate::store::JournalDecoder,
    ) -> Option<SanitizedAlertEvent> {
        self.database_name = self.database_name.map(|_| culprit_model::REDACTED_PLACEHOLDER.to_owned());
        let prose_withheld = self.culprit_query.is_none()
            && self.headline.is_empty()
            && self.summary.is_empty()
            && self.victim_summary.is_none()
            && self.developer_action.is_none()
            && self.verification.is_none()
            && self.proximity_marks.is_empty();
        let valid = !self.dedup_key.contains(char::is_control)
            && (prose_withheld || self.engine.is_some())
            && self.proximity_marks.len() <= MAX_MARKS
            && self.deep_link.as_deref().is_none_or(|link| validate_deep_link(link).as_deref() == Some(link))
            && self.bounded_fields().all(|(text, limit)| is_bounded_text(text, limit));
        valid.then(|| SanitizedAlertEvent(Arc::new(self)))
    }

    fn bounded_fields(&mut self) -> impl Iterator<Item = (&mut String, usize)> {
        [
            (Some(&mut self.resource_alias), MAX_NAME_CHARS),
            (self.database_name.as_mut(), MAX_NAME_CHARS),
            (self.environment.as_mut(), MAX_ENVIRONMENT_CHARS),
            (Some(&mut self.headline), MAX_FIELD_CHARS),
            (Some(&mut self.summary), MAX_FIELD_CHARS),
            (self.culprit_query.as_mut(), MAX_QUERY_CHARS),
            (self.victim_summary.as_mut(), MAX_FIELD_CHARS),
            (self.developer_action.as_mut(), MAX_FIELD_CHARS),
            (self.verification.as_mut(), MAX_FIELD_CHARS),
            (Some(&mut self.observed_at), MAX_TIMESTAMP_CHARS),
        ]
        .into_iter()
        .filter_map(|(field, limit)| field.map(|value| (value, limit)))
        .chain(self.proximity_marks.iter_mut().map(|mark| (mark, MAX_NAME_CHARS)))
    }
}

// A correlation key is an identity. Preserve every printable character, including quotes and backslashes.
fn sanitize_correlation_key(key: String) -> String {
    if !key.contains(char::is_control) {
        return key;
    }
    let mut sanitized = String::with_capacity(key.len());
    for ch in key.chars() {
        if ch.is_control() {
            sanitized.extend(ch.escape_debug());
        } else {
            sanitized.push(ch);
        }
    }
    sanitized
}

// A truncated preview has exactly one additional character, its ellipsis.
fn is_bounded_text(value: &str, limit: usize) -> bool {
    !value.chars().any(char::is_control) && value.strip_suffix('…').unwrap_or(value).chars().count() <= limit
}

/// Immutable once-sanitized fields shared by the evaluator, outbox, and sinks.
/// The fields can be borrowed for rendering, but cannot be cloned or moved out for another sanitizing pass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct SanitizedAlertEvent(Arc<RedactedAlertEvent>);

impl std::ops::Deref for SanitizedAlertEvent {
    type Target = RedactedAlertEvent;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
