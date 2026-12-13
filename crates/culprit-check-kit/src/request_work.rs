//! Presentation supplied by a native owner after qualifying request-work evidence.

use culprit_model::i18n::ReportText;
use culprit_model::{Metric, format};

pub struct RequestWorkDetails {
    pub title: Option<String>,
    pub explanation: ReportText,
    pub metrics: Vec<Metric>,
    pub investigation: ReportText,
    pub verify: ReportText,
}

pub fn counter_metrics<'a>(fields: impl IntoIterator<Item = (&'a str, &'a Option<String>)>) -> Vec<Metric> {
    fields
        .into_iter()
        .filter_map(|(label, value)| {
            value.as_ref().map(|value| Metric::said_text(label, format::digits(value.clone())))
        })
        .collect()
}
