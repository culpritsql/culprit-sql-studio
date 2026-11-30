use crate::views::current_request_work::{Details, counter_metrics};
use culprit_core::{Metric, format, key, t, telemetry::*};

pub(crate) fn not_observed_summary(profile: CurrentRequestWorkProfile) -> Option<String> {
    (profile == CurrentRequestWorkProfile::ClickHouseProcess).then(|| t!("view.current_request_work.clickhouse.absent"))
}

pub(crate) fn try_entry_title(row: &CurrentRequestWorkObservation) -> Option<String> {
    match (&row.native, &row.actor.request) {
        (CurrentRequestWorkNative::ClickHouse { .. }, Some(request)) => {
            Some(t!("view.current_request_work.clickhouse.query", request = &request.id))
        }
        _ => None,
    }
}

pub(crate) fn try_details(native: &CurrentRequestWorkNative) -> Option<Details> {
    match native {
        CurrentRequestWorkNative::ClickHouse { work, .. } => Some(details(work)),
        _ => None,
    }
}

fn details(work: &RequestResourceCounters) -> Details {
    Details {
        explanation: t!("view.current_request_work.clickhouse.observed"),
        metrics: counter_metrics([
            (key!("view.current_request_work.clickhouse.memory"), &work.memory_bytes),
            (key!("view.current_request_work.clickhouse.cpu"), &work.cpu_us),
        ])
        .into_iter()
        .chain([
            Metric::said_text(
                key!("view.current_request_work.clickhouse.read_rows"),
                format::digits(work.read_rows.clone()),
            ),
            Metric::said_text(
                key!("view.current_request_work.clickhouse.read_bytes"),
                format::digits(work.read_bytes.clone()),
            ),
            Metric::said_text(
                key!("view.current_request_work.clickhouse.written_rows"),
                format::digits(work.written_rows.clone()),
            ),
            Metric::said_text(
                key!("view.current_request_work.clickhouse.written_bytes"),
                format::digits(work.written_bytes.clone()),
            ),
            Metric::said_text(
                key!("view.current_request_work.clickhouse.elapsed"),
                format::digits(work.elapsed_us.clone()),
            ),
        ])
        .collect(),
        investigation: t!("view.current_request_work.clickhouse.investigate"),
        verify: t!("view.current_request_work.clickhouse.verify"),
    }
}
