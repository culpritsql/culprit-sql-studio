//! Per-fragment native wait statistics never imply an ordering or a combined distribution across fragments.
use culprit_model::{
    Metric, SourceState, format,
    i18n::Message,
    key,
    native_counters::MeasurementValue,
    runtime_measurement::{NativeMeasurementKey, RuntimeMetricUnit, WaitMeasurement},
    t,
};
use culprit_protocol::wait_semantics::{WaitCaptureCoverage, WaitCaptureState};

use super::runtime_fragments::{format_number, format_value};

pub const REPORT_TITLE: culprit_model::i18n::CatalogKey<'static> =
    culprit_model::catalog_key!("view.query_wait_fragments.title");

pub const MAX_QUERY_WAIT_DETAIL_ENTRIES: usize = 256;

pub struct WaitFragmentEntryData<Ref> {
    pub reference: Ref,
    pub native: NativeMeasurementKey,
    pub category: String,
    pub category_description: Option<String>,
    pub outcome_description: Option<String>,
    pub unit: RuntimeMetricUnit,
    pub metrics: Vec<Metric>,
}

pub struct WaitFragmentsPresentation<Ref> {
    pub source_state: SourceState,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub presentation_limited: bool,
    pub entries: Vec<WaitFragmentEntryData<Ref>>,
}

pub fn render_entries<Ref: Clone>(
    rows: &[(&Ref, &WaitMeasurement)],
    selected_rows: u32,
    read_complete: bool,
    references_complete: bool,
    capture: Option<(WaitCaptureState, WaitCaptureCoverage)>,
) -> WaitFragmentsPresentation<Ref> {
    let observed = rows.len();
    let presentation_limited = observed > MAX_QUERY_WAIT_DETAIL_ENTRIES;
    let mut limitations = vec![
        t!("view.query_wait_fragments.limit.fragments"),
        t!("view.query_wait_fragments.limit.history"),
        t!("view.query_wait_fragments.limit.scope"),
    ];
    if !references_complete {
        limitations.push(t!("view.query_wait_fragments.limit.identity"));
    }
    if capture.is_none_or(|(state, coverage)| {
        state != WaitCaptureState::Enabled || coverage != WaitCaptureCoverage::Qualified
    }) {
        limitations.push(t!("view.query_wait_fragments.limit.capture"));
    }
    if !read_complete {
        limitations.push(t!("view.query_wait_fragments.limit.partial"));
    }
    if presentation_limited {
        limitations.push(t!(
            "view.query_wait_fragments.limit.presentation",
            count = format::digits(MAX_QUERY_WAIT_DETAIL_ENTRIES.to_string())
        ));
    }
    let entries =
        rows.iter().take(MAX_QUERY_WAIT_DETAIL_ENTRIES).map(|&(reference, wait)| entry(reference, wait)).collect();
    WaitFragmentsPresentation {
        source_state: if !read_complete || !references_complete {
            SourceState::Partial
        } else if observed == 0 {
            SourceState::Empty
        } else {
            SourceState::Collected
        },
        source_reason: None,
        title: culprit_model::i18n::ReportText::title(REPORT_TITLE),
        summary: t!(
            "view.query_wait_fragments.summary",
            observed = format::digits(observed.to_string()),
            selected = format::digits(selected_rows.to_string())
        ),
        limitations,
        presentation_limited,
        entries,
    }
}

pub fn unavailable_presentation<Ref>(reason: &Message) -> WaitFragmentsPresentation<Ref> {
    let rendered = reason.render();
    WaitFragmentsPresentation {
        source_state: SourceState::Unavailable,
        source_reason: Some(reason.clone().into()),
        title: culprit_model::i18n::ReportText::title(REPORT_TITLE),
        summary: t!("view.query_wait_fragments.unavailable"),
        limitations: vec![rendered],
        presentation_limited: false,
        entries: vec![],
    }
}

fn entry<Ref: Clone>(reference: &Ref, wait: &WaitMeasurement) -> WaitFragmentEntryData<Ref> {
    WaitFragmentEntryData {
        reference: reference.clone(),
        native: wait.key.clone(),
        category: wait.category.clone(),
        category_description: wait.category_description.clone(),
        outcome_description: wait.outcome_description.clone(),
        unit: wait.unit,
        metrics: [
            (key!("view.query_wait_fragments.metric.total"), Some(value(&wait.total, wait.unit))),
            (key!("view.query_wait_fragments.metric.average"), wait.average.map(|v| number(v, wait.unit))),
            (key!("view.query_wait_fragments.metric.minimum"), wait.minimum.as_ref().map(|v| value(v, wait.unit))),
            (key!("view.query_wait_fragments.metric.maximum"), wait.maximum.as_ref().map(|v| value(v, wait.unit))),
            (key!("view.query_wait_fragments.metric.last"), wait.last.as_ref().map(|v| value(v, wait.unit))),
            (key!("view.query_wait_fragments.metric.deviation"), wait.standard_deviation.map(|v| number(v, wait.unit))),
        ]
        .into_iter()
        .map(|(key, value)| Metric::said_text(key, value.unwrap_or_else(|| t!("view.query_wait_fragments.unknown"))))
        .collect(),
    }
}

fn value(value: &MeasurementValue, unit: RuntimeMetricUnit) -> String {
    format_value(value, unit, key!("view.query_wait_fragments.quantity"))
}

fn number(value: f64, unit: RuntimeMetricUnit) -> String {
    format_number(value, unit, key!("view.query_wait_fragments.quantity"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::message;

    #[test]
    fn flags_capture_and_partial_read_limitations() {
        let partial = render_entries::<()>(&[], 2, false, false, None);
        assert_eq!(partial.source_state, SourceState::Partial);
        assert!(partial.limitations.contains(&t!("view.query_wait_fragments.limit.capture")));
        assert!(partial.limitations.contains(&t!("view.query_wait_fragments.limit.identity")));
        assert!(partial.limitations.contains(&t!("view.query_wait_fragments.limit.partial")));

        let qualified =
            render_entries::<()>(&[], 0, true, true, Some((WaitCaptureState::Enabled, WaitCaptureCoverage::Qualified)));
        assert_eq!(qualified.source_state, SourceState::Empty);
        assert!(!qualified.limitations.contains(&t!("view.query_wait_fragments.limit.capture")));

        let unavail = unavailable_presentation::<()>(&message!("view.query_wait_fragments.unavailable"));
        assert_eq!(unavail.source_state, SourceState::Unavailable);
    }
}
