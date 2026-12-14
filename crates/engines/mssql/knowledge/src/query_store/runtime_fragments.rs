//! Exact original runtime fragments retain native endpoints independently of any workload aggregation.
use super::fragments::{self, FragmentRead, MAX_FRAGMENT_ENTRIES};
use crate::query_store::{RuntimeMeasurement, page_server_reads::report::explain_statistics};
use culprit_model::{
    Metric, Result, SourceState, format,
    i18n::{self, Message},
    key,
    native_counters::MeasurementValue,
    runtime_measurement::{RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit},
    t,
};
use culprit_mssql_portable::reports::fragments::{
    QueryRuntimeFragmentEntry, QueryRuntimeFragmentMetric, QueryRuntimeFragmentReport,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.runtime_fragments.title"));

pub fn render<'a, Ref: Clone + 'a, Read, Description>(
    read: FragmentRead<Read, Description>,
    rows: impl ExactSizeIterator<Item = Result<(&'a Ref, &'a RuntimeMeasurement)>>,
) -> Result<QueryRuntimeFragmentReport<Ref, Read, Description>> {
    let observed = rows.len();
    let source_state =
        fragments::source_state(read.selected_rows, observed, read.read_complete, read.references_complete)?;
    let limited = observed > MAX_FRAGMENT_ENTRIES;
    let mut limitations = vec![
        t!("view.runtime_fragments.limit.fragments"),
        t!("view.runtime_fragments.limit.scope"),
        t!("view.runtime_fragments.limit.memory"),
        t!("view.runtime_fragments.limit.timestamps"),
    ];
    if !read.references_complete {
        limitations.push(t!("view.runtime_fragments.limit.references"));
    }
    if !read.read_complete {
        limitations.push(t!("view.runtime_fragments.limit.partial"));
    }
    if limited {
        limitations.push(t!(
            "view.runtime_fragments.limit.presentation",
            count = format::digits(MAX_FRAGMENT_ENTRIES.to_string())
        ));
    }
    let entries = fragments::entries(rows, |(reference, row)| entry(reference, row))?;
    Ok(QueryRuntimeFragmentReport {
        source: read.source,
        selected_rows: Some(read.selected_rows),
        observed_rows: observed as u32,
        read_complete: read.read_complete,
        references_complete: Some(read.references_complete),
        read: Some(read.read),
        description: Some(read.description),
        collected_from: Some(read.collected_from),
        collected_until: Some(read.collected_until),
        source_state,
        source_reason: None,
        title: REPORT_TITLE.display(),
        summary: t!(
            "view.runtime_fragments.summary",
            observed = format::digits(observed.to_string()),
            selected = format::digits(read.selected_rows.to_string())
        ),
        limitations,
        presentation_limited: limited,
        entries,
    })
}

pub fn unavailable<Ref, Read, Description>(reason: &Message) -> QueryRuntimeFragmentReport<Ref, Read, Description> {
    let rendered = reason.render();
    QueryRuntimeFragmentReport {
        source: super::QUERY_STORE.name.into(),
        selected_rows: None,
        observed_rows: 0,
        read_complete: false,
        references_complete: None,
        read: None,
        description: None,
        collected_from: None,
        collected_until: None,
        source_state: SourceState::Unavailable,
        source_reason: Some(reason.clone().into()),
        title: REPORT_TITLE.display(),
        summary: t!("view.runtime_fragments.unavailable"),
        limitations: vec![rendered],
        presentation_limited: false,
        entries: vec![],
    }
}

fn entry<Ref: Clone>(reference: &Ref, runtime: &RuntimeMeasurement) -> Result<QueryRuntimeFragmentEntry<Ref>> {
    Ok(QueryRuntimeFragmentEntry {
        reference: reference.clone(),
        native: runtime.key.clone(),
        executions: runtime.executions.clone(),
        first_execution_at: runtime.first_execution_at.clone(),
        last_execution_at: runtime.last_execution_at.clone(),
        metrics: runtime.metrics.iter().map(metric).collect(),
        page_server_reads: runtime.page_server_reads.clone(),
        page_server_explanation: runtime
            .page_server_reads
            .as_deref()
            .map(|statistics| explain_statistics(statistics, None).map(Box::new))
            .transpose()?,
    })
}

fn metric(metric: &RuntimeMetric) -> QueryRuntimeFragmentMetric {
    let value = |value: &MeasurementValue| format_value(value, metric.unit, key!("view.runtime_fragments.quantity"));
    let number = |value| format_number(value, metric.unit, key!("view.runtime_fragments.quantity"));
    QueryRuntimeFragmentMetric {
        key: metric.key.clone(),
        unit: metric.unit,
        title: title(&metric.key),
        statistics: [
            (key!("view.runtime_fragments.stat.average"), metric.average.map(number)),
            (key!("view.runtime_fragments.stat.last"), metric.last.as_ref().map(value)),
            (key!("view.runtime_fragments.stat.minimum"), metric.minimum.as_ref().map(value)),
            (key!("view.runtime_fragments.stat.maximum"), metric.maximum.as_ref().map(value)),
            (key!("view.runtime_fragments.stat.deviation"), metric.standard_deviation.map(number)),
        ]
        .into_iter()
        .map(|(key, value)| Metric::said_text(key, value.unwrap_or_else(|| t!("view.runtime_fragments.unknown"))))
        .collect(),
    }
}

fn title(key: &RuntimeMetricKey) -> String {
    match key {
        RuntimeMetricKey::Duration => t!("view.runtime_fragments.metric.duration"),
        RuntimeMetricKey::CpuTime => t!("view.runtime_fragments.metric.cpu"),
        RuntimeMetricKey::LogicalReads => t!("view.runtime_fragments.metric.logical_reads"),
        RuntimeMetricKey::PhysicalReads => t!("view.runtime_fragments.metric.physical_reads"),
        RuntimeMetricKey::PhysicalReadOperations => t!("view.runtime_fragments.metric.read_operations"),
        RuntimeMetricKey::LogicalWrites => t!("view.runtime_fragments.metric.logical_writes"),
        RuntimeMetricKey::Rows => t!("view.runtime_fragments.metric.rows"),
        RuntimeMetricKey::Parallelism => t!("view.runtime_fragments.metric.parallelism"),
        RuntimeMetricKey::PeakMemory => t!("view.runtime_fragments.metric.memory"),
        RuntimeMetricKey::LogBytes => t!("view.runtime_fragments.metric.log_bytes"),
        RuntimeMetricKey::TemporaryStorage => t!("view.runtime_fragments.metric.tempdb"),
        RuntimeMetricKey::Native(name) if name == "mssql.clr-time" => t!("view.runtime_fragments.metric.clr"),
        _ => t!("view.runtime_fragments.metric.other"),
    }
}

pub(crate) fn format_value(value: &MeasurementValue, unit: RuntimeMetricUnit, quantity_key: &str) -> String {
    match value {
        MeasurementValue::Integer(value) => format_quantity(format::digits(value.to_string()), unit, quantity_key),
        MeasurementValue::Real(value) => format_number(*value, unit, quantity_key),
    }
}

pub(crate) fn format_number(value: f64, unit: RuntimeMetricUnit, quantity_key: &str) -> String {
    format_quantity(format::digits(value.to_string()), unit, quantity_key)
}

fn format_quantity(value: String, unit: RuntimeMetricUnit, quantity_key: &str) -> String {
    let symbol = match unit {
        RuntimeMetricUnit::Picoseconds => "ps",
        RuntimeMetricUnit::Nanoseconds => "ns",
        RuntimeMetricUnit::Microseconds => "µs",
        RuntimeMetricUnit::Milliseconds => "ms",
        RuntimeMetricUnit::Seconds => "s",
        RuntimeMetricUnit::Bytes => "B",
        RuntimeMetricUnit::Pages { bytes_per_page } => {
            return t!(
                "view.runtime_fragments.pages",
                value = value,
                bytes = format::digits(bytes_per_page.to_string())
            );
        }
        RuntimeMetricUnit::Count | RuntimeMetricUnit::Ratio => return value,
    };
    i18n::t(quantity_key, &[("value", value.as_str().into()), ("unit", symbol.into())])
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::message;

    #[test]
    fn formats_clr_metric_and_unavailable_presentation() {
        assert_eq!(title(&RuntimeMetricKey::Native("mssql.clr-time".into())), t!("view.runtime_fragments.metric.clr"));
        let unavail = unavailable::<(), (), ()>(&message!("view.runtime_fragments.unavailable"));
        assert_eq!(unavail.source_state, SourceState::Unavailable);
        assert!(unavail.entries.is_empty());
        let empty = render::<(), _, _>(fragments::recorded(0, true, true), std::iter::empty()).unwrap();
        assert_eq!(empty.source_state, SourceState::Empty);
        let partial = render::<(), _, _>(fragments::recorded(3, false, false), std::iter::empty()).unwrap();
        assert_eq!(partial.source_state, SourceState::Partial);
        assert!(partial.limitations.contains(&t!("view.runtime_fragments.limit.references")));
        assert!(partial.limitations.contains(&t!("view.runtime_fragments.limit.partial")));
    }
}
