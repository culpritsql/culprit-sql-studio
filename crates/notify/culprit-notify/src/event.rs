use crate::{AlertCategory, AlertSeverity, AlertTransition, deterministic_dedup_key, valid_queue_timestamp};
use culprit_model::{
    Environment, GrammarProfile, REDACTED_PLACEHOLDER, Roster,
    derived_diagnosis::{AnsweredStatementKind, DerivedAttributionStatus},
    format,
    i18n::{self, Message, MessageKeyword, MessageValue},
    message,
    moment::MomentTime,
    sql::{redact_sql_for_grammar, scanner::one_line_template},
    t, without_secrets,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const MAX_QUERY_CHARS: usize = 2048;
const MAX_NAME_CHARS: usize = 128;
const CORRELATION_DIGEST_HEX: usize = 32;

/// What Culprit's own status query calls the evidence of a resource. A batch comes from outside, so any other word in
/// its place stays hidden.
const AVAILABILITY_STATES: [&str; 15] = [
    "observed",
    "stale",
    "no-longer-read",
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

/// The statement to look at first, as its case names it. The read of all answers in a store has the same three in the
/// columns `Sql`, `SqlKind` and `AttributionStatus`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseStatement {
    pub sql: String,
    /// What it is in the case. It may only have waited.
    pub kind: AnsweredStatementKind,
    /// How far the cause of the case is known.
    pub status: DerivedAttributionStatus,
}

/// The statement in an alert, and why it is there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "from", rename_all = "kebab-case", deny_unknown_fields)]
pub enum AlertedStatement {
    Case(CaseStatement),
    /// It became slower than before. That was measured, and nobody asked why.
    Comparison {
        sql: String,
    },
}

impl AlertedStatement {
    pub fn sql(&self) -> &str {
        match self {
            Self::Case(CaseStatement { sql, .. }) | Self::Comparison { sql } => sql,
        }
    }

    /// Stands before its text. Only a proven statement is called responsible.
    pub fn label(&self) -> String {
        match self {
            Self::Case(CaseStatement { kind, .. }) => match kind {
                AnsweredStatementKind::Responsible => t!("notify.event.statement.responsible"),
                AnsweredStatementKind::Supported => t!("notify.event.statement.supported"),
                AnsweredStatementKind::SupportedBatch => t!("notify.event.statement.supported_batch"),
                AnsweredStatementKind::Possible => t!("notify.event.statement.possible"),
                AnsweredStatementKind::InRing => t!("notify.event.statement.in_ring"),
                AnsweredStatementKind::InRingBatch => t!("notify.event.statement.in_ring_batch"),
                AnsweredStatementKind::InLine => t!("notify.event.statement.in_line"),
                AnsweredStatementKind::Suffered => t!("notify.event.statement.suffered"),
                AnsweredStatementKind::Current => t!("notify.event.statement.current"),
                AnsweredStatementKind::Previous => t!("notify.event.statement.previous"),
            },
            Self::Comparison { .. } => t!("notify.event.statement.slower"),
        }
    }

    /// A batch comes from outside, so its text may have values, and it may say more than its status does.
    fn admitted(self, grammar: &GrammarProfile) -> Self {
        match self {
            Self::Case(CaseStatement { sql, kind, status }) => {
                Self::Case(CaseStatement { sql: on_one_line(sql, grammar), kind: kind.in_case(status), status })
            }
            Self::Comparison { sql } => Self::Comparison { sql: on_one_line(sql, grammar) },
        }
    }
}

fn on_one_line(sql: String, grammar: &GrammarProfile) -> String {
    if sql == REDACTED_PLACEHOLDER {
        return sql;
    }
    let shown = one_line_template(&redact_sql_for_grammar(&sql, grammar), grammar, MAX_QUERY_CHARS);
    // A quoted name can hold a line break, and a message has one line for the statement.
    if shown.chars().any(char::is_control) { REDACTED_PLACEHOLDER.to_owned() } else { shown }
}

/// How an incident went on. The same trouble has one alert at a time, also if the incident of another connection follows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "as", rename_all = "kebab-case", deny_unknown_fields)]
pub enum IncidentCourse {
    /// The other one follows the trouble from here on. Its connection isn't always known yet.
    GoesOn {
        at: Option<String>,
    },
    /// This one follows what was reported there before.
    TakesOver {
        from: Vec<String>,
    },
    TakesOverMany {
        count: usize,
    },
    /// It was over at once.
    Happened {
        /// Since the last message about the same trouble, or so far if there was none.
        times: u32,
        /// There was a message about it before.
        again: bool,
        /// `None` if the server records no time for it.
        last: Option<MomentTime>,
    },
}
/// A short server can be behind the alert of each of its databases.
const MOST_NAMED: usize = 5;

impl IncidentCourse {
    pub(crate) fn takes_over(from: Vec<String>) -> Option<Self> {
        match from.len() {
            0 => None,
            count if count > MOST_NAMED => Some(Self::TakesOverMany { count }),
            _ => Some(Self::TakesOver { from }),
        }
    }

    fn shown(self) -> Self {
        match self {
            Self::GoesOn { at } => Self::GoesOn { at: at.as_deref().map(shown_name) },
            Self::TakesOver { from } => Self::TakesOver { from: from.iter().map(|name| shown_name(name)).collect() },
            Self::TakesOverMany { .. } => self,
            Self::Happened { times, again, last } => {
                Self::Happened { times, again, last: last.filter(MomentTime::is_valid) }
            }
        }
    }
}

/// `read_at` is when Culprit read of it.
fn about_moments(times: u32, again: bool, last: Option<&MomentTime>, read_at: &str) -> Message {
    let time = |at: &str| MessageValue::Timestamp(at.to_owned());
    let at = |clock, at: &str| {
        message!("notify.event.happened_at", clock = MessageValue::Keyword(MessageKeyword::new(clock)), at = time(at))
    };
    let when = match last {
        Some(MomentTime::Utc(utc)) => at("utc", utc.as_str()),
        Some(MomentTime::OfServer(local)) => at("server", local),
        Some(MomentTime::Between { after, until }) => {
            message!("notify.event.happened_between", after = time(after.as_str()), until = time(until.as_str()))
        }
        None => message!("notify.event.happened_undated", at = time(read_at)),
    };
    let how_often = match (again, times) {
        (true, _) => Some(message!("notify.event.happened_since", times = times)),
        (false, 0 | 1) => None,
        (false, _) => Some(message!("notify.event.happened_times", times = times)),
    };
    let end = [message!("notify.event.no_all_clear"), message!("notify.event.review_summary")];
    Message::paragraph([when].into_iter().chain(how_often).chain(end).collect())
}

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
    pub statement: Option<AlertedStatement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub course: Option<IncidentCourse>,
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

    /// What stands before the headline of a message.
    pub fn badge(&self) -> String {
        match self.transition {
            AlertTransition::GoesOn => t!("notify.event.badge_goes_on"),
            AlertTransition::Resolved | AlertTransition::AvailabilityRecovered => t!("notify.event.badge_resolved"),
            AlertTransition::Triggered | AlertTransition::Happened | AlertTransition::AvailabilityDegraded => {
                self.severity.label().into()
            }
        }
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
            statement: self.statement.clone(),
            course: self.course.clone(),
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
            (_, AlertTransition::GoesOn) => match &self.course {
                Some(IncidentCourse::GoesOn { at: Some(other) }) => {
                    t!("notify.event.incident_goes_on", alias = alias, other = other)
                }
                _ => t!("notify.event.incident_goes_on_elsewhere", alias = alias),
            },
            (AlertCategory::Incident, AlertTransition::Resolved) => t!("notify.event.incident_resolved", alias = alias),
            (AlertCategory::HighFinding, AlertTransition::Resolved) => {
                t!("notify.event.finding_resolved", alias = alias)
            }
            _ => match &self.course {
                Some(IncidentCourse::TakesOver { from }) => {
                    t!("notify.event.incident_takes_over", others = format::list(from))
                }
                Some(IncidentCourse::TakesOverMany { count }) => {
                    t!("notify.event.incident_takes_over_many", count = format::count(*count as f64))
                }
                Some(IncidentCourse::Happened { times, again, last }) => {
                    about_moments(*times, *again, last.as_ref(), &self.observed_at).render()
                }
                _ => t!("notify.event.review_summary"),
            },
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
    pub statement: Option<AlertedStatement>,
    pub course: Option<IncidentCourse>,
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
        let statement = self.statement.and_then(|statement| Some(statement.admitted(admitted.as_ref()?.grammar())));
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
            statement,
            course: self.course.map(IncidentCourse::shown),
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
