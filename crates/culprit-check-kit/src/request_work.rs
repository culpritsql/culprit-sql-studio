//! Presentation supplied by a native owner after qualifying request-work evidence.

use culprit_model::i18n::{Message, ReportText};
use culprit_model::{Metric, format};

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

pub fn counter_metrics<'a>(fields: impl IntoIterator<Item = (&'a str, &'a Option<String>)>) -> Vec<Metric> {
    fields
        .into_iter()
        .filter_map(|(label, value)| {
            value.as_ref().map(|value| Metric::said_text(label, format::digits(value.clone())))
        })
        .collect()
}
