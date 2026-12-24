use culprit_core::{CollectedSourceOverheadAnalysis, SourceOverheadReport};
use culprit_model::{format, t};

const TEMPLATE_LIMIT: usize = 5;

pub fn source_overhead(report: &SourceOverheadReport) -> String {
    let evidence = &report.evidence;
    let mut text = format!("{}\n{}", report.title, report.summary);
    text.push('\n');
    text.push_str(&match &evidence.finished_at {
        Some(until) => t!("view.source_overhead.cli.bounds", from = &evidence.started_at, until = until),
        None => t!("view.source_overhead.cli.unfinished", from = &evidence.started_at),
    });
    if let Some(count) = evidence.source_queries {
        text.push('\n');
        text.push_str(&t!("view.source_overhead.cli.total", count = format::digits(count.to_string())));
    }
    append_work(
        &mut text,
        evidence.read_metrics.as_ref(),
        &report.template_order,
        report.connection_work.as_ref(),
        report.native_interval.as_ref(),
    );
    for limitation in &report.limitations {
        text.push('\n');
        text.push_str(limitation);
    }
    text
}

pub fn collected_source_overhead(analysis: &CollectedSourceOverheadAnalysis) -> String {
    let mut text = source_overhead(&analysis.report);
    text.push('\n');
    text.push_str(&t!(
        "view.source_overhead.cli.archive",
        queries = format::digits(analysis.metrics.queries.to_string()),
        bytes = format::digits(analysis.metrics.response_bytes.to_string()),
        proof = format::digits(analysis.metrics.proof_bytes.to_string()),
        objects = format::digits(analysis.metrics.recovery_objects.to_string()),
        recovery_bytes = format::digits(analysis.metrics.recovery_bytes.to_string())
    ));
    text
}

/// Saved history uses the existing bounded template formatter; unavailable originals never get fake clocks.
pub fn historical_source_overhead(reports: &[culprit_core::HistoricalSourceOverhead]) -> String {
    let mut text = t!("view.source_overhead.saved_summary");
    for report in reports.iter().take(crate::presentation::text::BRIEF_FINDING_LIMIT) {
        text.push_str("\n\n");
        match report {
            culprit_core::HistoricalSourceOverhead::Available { report, .. } => text.push_str(&source_overhead(report)),
            culprit_core::HistoricalSourceOverhead::Unavailable { reason } => text.push_str(reason),
        }
    }
    if reports.len() > crate::presentation::text::BRIEF_FINDING_LIMIT {
        text.push('\n');
        text.push_str(&t!(
            "view.source_overhead.history_overflow",
            shown = format::digits(crate::presentation::text::BRIEF_FINDING_LIMIT.to_string()),
            recorded = format::digits(reports.len().to_string())
        ));
    }
    text
}

/// A statement that finished without a row has nothing to add to the time that is already shown.
fn slowest(timing: &culprit_protocol::StatementTiming) -> Option<String> {
    match (timing.first_row_ms.map(format::duration), timing.last_row_ms.map(format::duration)) {
        (Some(first), Some(last)) => Some(t!("view.source_overhead.cli.slowest", first = first, last = last)),
        (Some(first), None) => Some(t!("view.source_overhead.cli.slowest_unfinished", first = first)),
        (None, None) => Some(t!("view.source_overhead.cli.slowest_without_rows")),
        (None, Some(_)) => None,
    }
}

#[cfg(test)]
mod tests;

/// Shared numerical/connection/native leaf formatting only; no capture or authority is constructed.
pub(super) fn append_work(
    text: &mut String,
    metrics: Option<&culprit_core::telemetry::ReadWorkSummary>,
    order: &[u32],
    connection: Option<&culprit_model::reports::source_overhead::SourceConnectionExplanation>,
    native: Option<&culprit_model::reports::source_overhead::SourceNativeIntervalExplanation>,
) {
    if let Some(metrics) = metrics {
        for index in order.iter().take(TEMPLATE_LIMIT) {
            let Some(metric) = metrics.templates.get(*index as usize) else { continue };
            text.push_str("\n\n");
            text.push_str(&t!(
                "view.source_overhead.cli.template",
                id = &metric.template_id,
                elapsed = format::duration(metric.client_elapsed_ms),
                completed = format::digits(metric.completed_tasks.to_string()),
                failures = format::digits(metric.failures.to_string())
            ));
            text.push('\n');
            text.push_str(&t!(
                "view.source_overhead.cli.values",
                rows = format::digits(metric.rows_decoded.into()),
                bytes = format::digits(metric.charged_value_bytes.into()),
                timeouts = format::digits(metric.timeouts.to_string()),
                cancellations = format::digits(metric.cancellations.to_string()),
                unconfirmed = format::digits(metric.unconfirmed_cancellations.to_string())
            ));
            if let Some(slowest) = metric.slowest.as_ref().and_then(slowest) {
                text.push('\n');
                text.push_str(&slowest);
            }
        }
        if order.len() > TEMPLATE_LIMIT {
            text.push('\n');
            text.push_str(&t!(
                "view.source_overhead.cli.presentation",
                shown = format::digits(TEMPLATE_LIMIT.to_string()),
                recorded = format::digits(metrics.templates.len().to_string())
            ));
        }
    }
    if let Some(connection) = connection {
        text.push_str("\n\n");
        text.push_str(&connection.summary);
        for line in connection.observations.iter().chain(&connection.limitations) {
            text.push('\n');
            text.push_str(line);
        }
    }
    if let Some(native) = native {
        text.push_str("\n\n");
        text.push_str(&native.summary);
        for detail in native.measurements.iter().chain(&native.limitations) {
            text.push('\n');
            text.push_str(detail);
        }
    }
}
