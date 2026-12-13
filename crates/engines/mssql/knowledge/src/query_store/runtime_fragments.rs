//! Exact original runtime fragments retain native endpoints independently of any workload aggregation.
use culprit_model::{
    Metric, Result, SourceState, format,
    i18n::{self, Message},
    key,
    native_counters::MeasurementValue,
    runtime_measurement::{NativeMeasurementKey, RuntimeMetric, RuntimeMetricKey, RuntimeMetricUnit},
    t,
};
use culprit_mssql_portable::reports::page_reads::PageServerReadStatistics;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::query_store::{
    RuntimeMeasurement,
    page_server_reads::report::{PageServerReadExplanation, explain_statistics},
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.runtime_fragments.title"));

pub const MAX_QUERY_RUNTIME_DETAIL_ENTRIES: usize = 256;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueryRuntimeFragmentMetric {
    pub key: RuntimeMetricKey,
    pub unit: RuntimeMetricUnit,
    pub title: String,
    pub statistics: Vec<Metric>,
}

pub struct RuntimeFragmentEntryData<Ref> {
    pub reference: Ref,
    pub native: NativeMeasurementKey,
    pub executions: String,
    pub first_execution_at: Option<String>,
    pub last_execution_at: Option<String>,
    pub metrics: Vec<QueryRuntimeFragmentMetric>,
    pub page_server_reads: Option<Box<PageServerReadStatistics>>,
    pub page_server_explanation: Option<Box<PageServerReadExplanation>>,
}

pub struct RuntimeFragmentsPresentation<Ref> {
    pub source_state: SourceState,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub presentation_limited: bool,
    pub entries: Vec<RuntimeFragmentEntryData<Ref>>,
}

pub fn render_entries<Ref: Clone>(
    rows: &[(&Ref, &RuntimeMeasurement)],
    selected_rows: u32,
    read_complete: bool,
    references_complete: bool,
) -> Result<RuntimeFragmentsPresentation<Ref>> {
    let observed = rows.len();
    let limited = observed > MAX_QUERY_RUNTIME_DETAIL_ENTRIES;
    let mut limitations = vec![
        t!("view.runtime_fragments.limit.fragments"),
        t!("view.runtime_fragments.limit.scope"),
        t!("view.runtime_fragments.limit.memory"),
        t!("view.runtime_fragments.limit.timestamps"),
    ];
    if !references_complete {
        limitations.push(t!("view.runtime_fragments.limit.references"));
    }
    if !read_complete {
        limitations.push(t!("view.runtime_fragments.limit.partial"));
    }
    if limited {
        limitations.push(t!(
            "view.runtime_fragments.limit.presentation",
            count = format::digits(MAX_QUERY_RUNTIME_DETAIL_ENTRIES.to_string())
        ));
    }
    let entries = rows
        .iter()
        .take(MAX_QUERY_RUNTIME_DETAIL_ENTRIES)
        .map(|&(reference, runtime)| entry(reference, runtime))
        .collect::<Result<Vec<_>>>()?;
    Ok(RuntimeFragmentsPresentation {
        source_state: if !read_complete || !references_complete {
            SourceState::Partial
        } else if observed == 0 {
            SourceState::Empty
        } else {
            SourceState::Collected
        },
        source_reason: None,
        title: REPORT_TITLE.display(),
        summary: t!(
            "view.runtime_fragments.summary",
            observed = format::digits(observed.to_string()),
            selected = format::digits(selected_rows.to_string())
        ),
        limitations,
        presentation_limited: limited,
        entries,
    })
}

pub fn unavailable_presentation<Ref>(reason: &Message) -> RuntimeFragmentsPresentation<Ref> {
    let rendered = reason.render();
    RuntimeFragmentsPresentation {
        source_state: SourceState::Unavailable,
        source_reason: Some(reason.clone().into()),
        title: REPORT_TITLE.display(),
        summary: t!("view.runtime_fragments.unavailable"),
        limitations: vec![rendered],
        presentation_limited: false,
        entries: vec![],
    }
}

fn entry<Ref: Clone>(reference: &Ref, runtime: &RuntimeMeasurement) -> Result<RuntimeFragmentEntryData<Ref>> {
    Ok(RuntimeFragmentEntryData {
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
        MeasurementValue::Integer(value) => format_quantity(format::digits(value.clone()), unit, quantity_key),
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
        let unavail = unavailable_presentation::<()>(&message!("view.runtime_fragments.unavailable"));
        assert_eq!(unavail.source_state, SourceState::Unavailable);
        assert!(unavail.entries.is_empty());
        let empty = render_entries::<()>(&[], 0, true, true).unwrap();
        assert_eq!(empty.source_state, SourceState::Empty);
        let partial = render_entries::<()>(&[], 3, false, false).unwrap();
        assert_eq!(partial.source_state, SourceState::Partial);
        assert!(partial.limitations.contains(&t!("view.runtime_fragments.limit.references")));
        assert!(partial.limitations.contains(&t!("view.runtime_fragments.limit.partial")));
    }
}
