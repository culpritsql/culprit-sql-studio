use crate::views::current_request_work::{Details, build_entry, counter_metrics};
use culprit_core::{
    CurrentRequestWorkEntry, Metric, ObservationBody, Result,
    facts::{ClickhouseFact, EngineFact},
    format, key, t,
    telemetry::*,
};

pub(crate) fn not_observed_summary(profile: CurrentRequestWorkProfile) -> Option<String> {
    (profile == CurrentRequestWorkProfile::ClickHouseProcess).then(|| t!("view.current_request_work.clickhouse.absent"))
}

pub(crate) fn try_entry(body: &ObservationBody) -> Option<Result<CurrentRequestWorkEntry>> {
    let ObservationBody::Engine(EngineFact::Clickhouse(ClickhouseFact::CurrentRequestWork(row))) = body else {
        return None;
    };
    let title = row
        .actor
        .request
        .as_ref()
        .map(|request| t!("view.current_request_work.clickhouse.query", request = &request.id));
    Some(row.key().map(|observation_key| {
        build_entry(
            observation_key,
            row.observed_at.clone(),
            row.actor.clone(),
            row.database.clone(),
            row.scope,
            row.statement_identity.clone(),
            row.statement.clone(),
            title,
            details(&row.work),
        )
    }))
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
