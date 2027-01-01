//! Presentation supplied by a native owner after qualifying request-work evidence.

use culprit_model::i18n::{Message, ReportText};
use culprit_model::{ActivityKey, ActivityScopeBasis, Metric, NativeIdentity, format};

/// How an engine follows a running request. Each engine that can do it does it in one way, so the engine of a capture
/// says which way that was.
pub trait OwnRequestWork: Sized {
    /// The command whose requests it finds, if it doesn't find every request that a poll shows. Then the read that finds who
    /// waits for whom has to bring the statement of any request, also of one that waits for nobody. It is asked first, and
    /// this one only about a request that turns out to run this command.
    const ONLY: Option<&'static str> = None;
    /// The source that its reads name. An empty or partial read has no row that could say whose it is.
    fn request_source() -> &'static str;
    /// Whether this is the statement that the engine would read for this request, found in this way.
    fn identifies_request(actor: &ActivityKey, scope: ActivityScopeBasis, statement: &NativeIdentity) -> bool;
    /// How to read what was found. It says what an empty read means, too.
    fn request_guidance(rows: &[&Self]) -> RequestWorkGuidance;
}

/// Native details belong to the same point that supplied the request and its measurement clock.
pub trait ExplainRequestWork {
    fn explain_request_work(&self) -> RequestWorkDetails;
}

pub struct RequestWorkDetails {
    pub title: Option<String>,
    pub explanation: ReportText,
    pub metrics: Vec<Metric>,
    pub investigation: ReportText,
    pub verify: ReportText,
}

/// Native interpretation, grouped so shared read and statement limitations keep their order.
pub struct RequestWorkGuidance {
    pub not_observed: Message,
    pub measurements: Vec<ReportText>,
    pub scope: Vec<ReportText>,
    pub counters: Vec<ReportText>,
    pub stages: Vec<ReportText>,
}

impl RequestWorkGuidance {
    pub fn new(not_observed: Message) -> Self {
        Self { not_observed, measurements: Vec::new(), scope: Vec::new(), counters: Vec::new(), stages: Vec::new() }
    }
}

pub fn counter_metrics<'a>(fields: impl IntoIterator<Item = (&'a str, Option<impl Into<String>>)>) -> Vec<Metric> {
    fields
        .into_iter()
        .filter_map(|(label, value)| value.map(|value| Metric::said_text(label, format::digits(value.into()))))
        .collect()
}
