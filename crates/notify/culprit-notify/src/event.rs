use crate::{AlertCategory, AlertSeverity, AlertTransition, deterministic_dedup_key, valid_queue_timestamp};
use culprit_model::{
    Environment, REDACTED_PLACEHOLDER, Roster, format, i18n, sql::redact_sql_for_grammar, t, without_secrets,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const MAX_QUERY_CHARS: usize = 2048;
const MAX_NAME_CHARS: usize = 128;
const CORRELATION_DIGEST_HEX: usize = 32;

/// What Culprit's own status query calls the evidence of a resource. A batch comes from outside, so any other word in
/// its place stays hidden.
const AVAILABILITY_STATES: [&str; 14] = [
    "observed",
    "stale",
    "partial",
    "incomplete-output",
    "collector-failing",
    "rules-unavailable",
    "unknown-clock",
    "clock-boundary",
    "invalid-max-age",
    "head-interpretation-unavailable",
    "first-observation-unavailable",
    "unknown-label",
    "ambiguous-label",
    "no-published-analysis",
];

/// Untrusted alert fields. Only a sanitized event may enter a delivery route.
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

    /// A caller-provided event has no authority to choose the archive URL or provide product wording.
    pub fn sanitized_in(self, roster: &Roster) -> SanitizedAlertEvent {
        self.facts().publish(roster, None)
    }

    fn facts(&self) -> AlertFacts<'_> {
        AlertFacts {
            category: self.category,
            transition: self.transition,
            severity: self.severity,
            dedup_key: self.dedup_key.clone(),
            engine: self.engine.as_ref(),
            resource: &self.resource_alias,
            database: self.database_name.as_deref(),
            environment: self.environment.as_deref(),
            observed_at: &self.observed_at,
            culprit_query: self.culprit_query.as_deref(),
            availability: None,
        }
    }

    // Only closed category/transition facts can select a frame. None of the free text on *AlertInput
    // distinguishes a product sentence from untrusted engine text.
    fn public_words(&self, availability: Option<&str>) -> (String, String) {
        let alias = &self.resource_alias;
        let headline = match self.category {
            AlertCategory::EvidenceAvailability => {
                return if self.transition == AlertTransition::AvailabilityRecovered {
                    (
                        t!("notify.event.availability_recovered_title", alias = alias),
                        t!("notify.event.availability_recovered_summary", alias = alias),
                    )
                } else {
                    let state = availability.unwrap_or(REDACTED_PLACEHOLDER);
                    (
                        t!("notify.event.availability_degraded_title", alias = alias, state = state),
                        t!("notify.event.availability_degraded_summary", alias = alias, detail = REDACTED_PLACEHOLDER),
                    )
                };
            }
            _ if self.engine.is_none() => return (String::new(), String::new()),
            AlertCategory::Incident => t!("notify.event.incident_title"),
            AlertCategory::HighFinding => t!("notify.event.high_finding_title"),
            AlertCategory::Deadlock => t!("notify.event.deadlock_title"),
            AlertCategory::Regression => t!("notify.event.regression_title"),
        };
        let summary = match (self.category, self.transition) {
            (AlertCategory::Incident, AlertTransition::Resolved) => t!("notify.event.incident_resolved", alias = alias),
            (AlertCategory::HighFinding, AlertTransition::Resolved) => {
                t!("notify.event.finding_resolved", alias = alias)
            }
            _ => t!("notify.event.review_summary"),
        };
        (headline, summary)
    }

    pub(crate) fn restore_from_journal(
        self,
        _decoder: &crate::store::JournalDecoder,
        roster: &Roster,
        archive_origin: Option<&str>,
    ) -> Option<SanitizedAlertEvent> {
        // Re-admit the engine and SQL before the first retry. A stale event cannot promote private
        // text by deserializing it as an already-sanitized alert. Preserve the evaluated language.
        if self.engine.is_none() && self.category != AlertCategory::EvidenceAvailability {
            return None;
        }
        let matches_words = || {
            let mut states = std::iter::once(None).chain(AVAILABILITY_STATES.map(Some));
            states.any(|state| self.public_words(state) == (self.headline.clone(), self.summary.clone()))
        };
        if !matches_words() && !i18n::languages().iter().any(|lang| i18n::scope(&lang.code, matches_words)) {
            return None;
        }
        let mut projected = self.facts().project(roster, archive_origin);
        // Preserve the evaluated wording across a locale change.
        projected.headline.clone_from(&self.headline);
        projected.summary.clone_from(&self.summary);
        (projected == self).then(|| SanitizedAlertEvent(Arc::new(self)))
    }
}

/// Only these inputs have a typed disclosure rule. Free text stays private, and no login, host or session is among them.
pub(crate) struct AlertFacts<'a> {
    pub category: AlertCategory,
    pub transition: AlertTransition,
    pub severity: AlertSeverity,
    pub dedup_key: String,
    pub engine: Option<&'a culprit_model::EngineId>,
    pub resource: &'a str,
    pub database: Option<&'a str>,
    pub environment: Option<&'a str>,
    pub observed_at: &'a str,
    pub culprit_query: Option<&'a str>,
    /// What the batch calls the state of the evidence.
    pub availability: Option<&'a str>,
}

impl AlertFacts<'_> {
    pub(crate) fn publish(self, roster: &Roster, archive_origin: Option<&str>) -> SanitizedAlertEvent {
        let state = self.availability.and_then(|state| AVAILABILITY_STATES.into_iter().find(|known| *known == state));
        let mut projected = self.project(roster, archive_origin);
        (projected.headline, projected.summary) = projected.public_words(state);
        SanitizedAlertEvent(Arc::new(projected))
    }

    fn project(self, roster: &Roster, archive_origin: Option<&str>) -> RedactedAlertEvent {
        let admitted = self.engine.and_then(|id| roster.resolve(id).ok());
        let culprit_query = self.culprit_query.and_then(|query| {
            let grammar = admitted.as_ref()?.grammar();
            if query == REDACTED_PLACEHOLDER {
                return Some(query.to_owned());
            }
            let redacted = redact_sql_for_grammar(query, grammar);
            // Withhold the whole template when a preview would split a name or an escape.
            if redacted.chars().any(char::is_control) || redacted.chars().count() > MAX_QUERY_CHARS {
                Some(REDACTED_PLACEHOLDER.to_owned())
            } else {
                Some(redacted)
            }
        });
        RedactedAlertEvent {
            category: self.category,
            transition: self.transition,
            severity: self.severity,
            engine: admitted.and(self.engine.cloned()),
            dedup_key: if is_correlation_key(self.category, &self.dedup_key) {
                self.dedup_key
            } else {
                deterministic_dedup_key(self.category, &[&self.dedup_key])
            },
            observed_at: if valid_queue_timestamp(self.observed_at) {
                self.observed_at.to_owned()
            } else {
                String::new()
            },
            resource_alias: shown_name(self.resource),
            database_name: self.database.map(shown_name),
            environment: self
                .environment
                .filter(|value| {
                    Environment::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(value))
                        .is_ok()
                })
                .map(str::to_owned),
            // Only a configured archive origin is public. A path or query could contain the resource alias.
            deep_link: archive_origin.map(str::to_owned),
            culprit_query,
            headline: String::new(),
            summary: String::new(),
            victim_summary: None,
            developer_action: None,
            verification: None,
            proximity_marks: Vec::new(),
        }
    }
}

/// A name comes from outside. It goes out on one line, short, without a password in it and unable to turn the text around
/// it. Each target escapes the rest for its own markup.
fn shown_name(raw: &str) -> String {
    let breaks_line = |ch: char| {
        ch.is_control() || matches!(ch, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let line = without_secrets(raw).replace(breaks_line, " ");
    match line.trim() {
        "" => REDACTED_PLACEHOLDER.to_owned(),
        name => format::text_excerpt(name, MAX_NAME_CHARS),
    }
}

fn is_correlation_key(category: AlertCategory, value: &str) -> bool {
    value
        .strip_prefix("culprit:")
        .and_then(|rest| rest.strip_prefix(category.slug()))
        .and_then(|rest| rest.strip_prefix(':'))
        .is_some_and(|digest| {
            digest.len() == CORRELATION_DIGEST_HEX
                && digest.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        })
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
