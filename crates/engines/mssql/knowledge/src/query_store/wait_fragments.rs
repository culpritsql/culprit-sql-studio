//! Per-fragment native wait statistics never imply an ordering or a combined distribution across fragments.
use culprit_model::{
    Metric, Result, SourceState, format,
    i18n::Message,
    key,
    native_counters::MeasurementValue,
    runtime_measurement::{RuntimeMetricUnit, WaitMeasurement},
    t,
};
use culprit_protocol::wait_semantics::{WaitCaptureCoverage, WaitCaptureState};

use super::fragments::{self, FragmentRead, MAX_FRAGMENT_ENTRIES};
use super::runtime_fragments::{format_number, format_value};
use culprit_mssql_portable::reports::fragments::QueryWaitFragmentEntry;

pub type QueryWaitFragmentReport<Ref, Read, Description> =
    culprit_mssql_portable::reports::fragments::QueryWaitFragmentReport<
        Ref,
        Read,
        Description,
        WaitCaptureState,
        WaitCaptureCoverage,
    >;

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.query_wait_fragments.title"));

pub fn render<'a, Ref: Clone + 'a, Read, Description>(
    read: FragmentRead<Read, Description>,
    rows: impl ExactSizeIterator<Item = Result<(&'a Ref, &'a WaitMeasurement)>>,
    capture: Option<(WaitCaptureState, WaitCaptureCoverage)>,
) -> Result<QueryWaitFragmentReport<Ref, Read, Description>> {
    let observed = rows.len();
    let source_state =
        fragments::source_state(read.selected_rows, observed, read.read_complete, read.references_complete)?;
    let limited = observed > MAX_FRAGMENT_ENTRIES;
    let mut limitations = vec![
        t!("view.query_wait_fragments.limit.fragments"),
        t!("view.query_wait_fragments.limit.history"),
        t!("view.query_wait_fragments.limit.scope"),
    ];
    if !read.references_complete {
        limitations.push(t!("view.query_wait_fragments.limit.identity"));
    }
    if capture.is_none_or(|(state, coverage)| {
        state != WaitCaptureState::Enabled || coverage != WaitCaptureCoverage::Qualified
    }) {
        limitations.push(t!("view.query_wait_fragments.limit.capture"));
    }
    if !read.read_complete {
        limitations.push(t!("view.query_wait_fragments.limit.partial"));
    }
    if limited {
        limitations.push(t!(
            "view.query_wait_fragments.limit.presentation",
            count = format::digits(MAX_FRAGMENT_ENTRIES.to_string())
        ));
    }
    let entries = fragments::entries(rows, |(reference, row)| Ok(entry(reference, row)))?;
    Ok(QueryWaitFragmentReport {
        source: read.source,
        selected_rows: Some(read.selected_rows),
        observed_rows: observed as u32,
        read_complete: read.read_complete,
        references_complete: Some(read.references_complete),
        read: Some(read.read),
        description: Some(read.description),
        collected_from: Some(read.collected_from),
        collected_until: Some(read.collected_until),
        capture: capture.map(|(state, _)| state),
        interval_coverage: capture.map(|(_, coverage)| coverage),
        source_state,
        source_reason: None,
        title: REPORT_TITLE.display(),
        summary: t!(
            "view.query_wait_fragments.summary",
            observed = format::digits(observed.to_string()),
            selected = format::digits(read.selected_rows.to_string())
        ),
        limitations,
        presentation_limited: limited,
        entries,
    })
}

pub fn unavailable<Ref, Read, Description>(reason: &Message) -> QueryWaitFragmentReport<Ref, Read, Description> {
    let rendered = reason.render();
    QueryWaitFragmentReport {
        source: super::QUERY_STORE.name.into(),
        selected_rows: None,
        observed_rows: 0,
        read_complete: false,
        references_complete: None,
        read: None,
        description: None,
        collected_from: None,
        collected_until: None,
        capture: None,
        interval_coverage: None,
        source_state: SourceState::Unavailable,
        source_reason: Some(reason.clone().into()),
        title: REPORT_TITLE.display(),
        summary: t!("view.query_wait_fragments.unavailable"),
        limitations: vec![rendered],
        presentation_limited: false,
        entries: vec![],
    }
}

fn entry<Ref: Clone>(reference: &Ref, wait: &WaitMeasurement) -> QueryWaitFragmentEntry<Ref> {
    QueryWaitFragmentEntry {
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
        let partial = render::<(), _, _>(fragments::recorded(2, false, false), std::iter::empty(), None).unwrap();
        assert_eq!(partial.source_state, SourceState::Partial);
        assert!(partial.limitations.contains(&t!("view.query_wait_fragments.limit.capture")));
        assert!(partial.limitations.contains(&t!("view.query_wait_fragments.limit.identity")));
        assert!(partial.limitations.contains(&t!("view.query_wait_fragments.limit.partial")));

        let qualified = render::<(), _, _>(
            fragments::recorded(0, true, true),
            std::iter::empty(),
            Some((WaitCaptureState::Enabled, WaitCaptureCoverage::Qualified)),
        )
        .unwrap();
        assert_eq!(qualified.source_state, SourceState::Empty);
        assert!(!qualified.limitations.contains(&t!("view.query_wait_fragments.limit.capture")));

        let unavail = unavailable::<(), (), ()>(&message!("view.query_wait_fragments.unavailable"));
        assert_eq!(unavail.source_state, SourceState::Unavailable);
    }
}
