//! Exact native wait inputs remain independent of category summaries, current pressure and query attribution.
use culprit_model::{MeasurementScope, Metric, Result, format, t};
use culprit_model::{
    coverage::{SourceOutcome, SourceState, StateSourceCoverage},
    time::ResetMarker,
};
use culprit_protocol::wait_semantics::counters::WaitCounterRead;
use culprit_protocol::{
    ObservationReadContext,
    reports::wait_counter_report::{WaitCounterEntry, WaitCounterIssue, WaitCounterReport},
    wait_semantics::WaitCounterObservation,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.wait_counters.title"));

pub const MAX_WAIT_COUNTER_ENTRIES: usize = 256;

/// Use the same native refusals and read-gap reasons for a standalone report and its snapshot.
pub fn source_outcomes(read: &WaitCounterRead<'_>) -> Result<Vec<SourceOutcome>> {
    read.sources().iter().map(|source| outcome(source, read.read_complete())).collect()
}

pub fn explain(
    read: WaitCounterRead<'_>,
    native_limitations: impl IntoIterator<Item = culprit_model::i18n::Message>,
) -> Result<WaitCounterReport> {
    let read_complete = read.read_complete();
    let observations = read.observations();
    let entries = observations.iter().take(MAX_WAIT_COUNTER_ENTRIES).map(entry).collect::<Vec<_>>();
    let sources = source_outcomes(&read)?;
    let partial = !read_complete
        || sources.iter().any(|source| {
            matches!(source.state, SourceState::Partial | SourceState::Unavailable | SourceState::NotApplicable)
        });
    let native_rows = read.native_rows();
    let entries_limited = entries.len() < observations.len();
    let mut limitations = vec![t!("view.wait_counters.limit.scope"), t!("view.wait_counters.limit.cause")];
    limitations.push(match read.context() {
        Some(ObservationReadContext::Collector { .. }) => t!("view.wait_counters.limit.client_clock"),
        Some(ObservationReadContext::Native { .. }) => t!("view.wait_counters.limit.native_clock"),
        None => t!("view.wait_counters.limit.clock_unavailable"),
    });
    limitations.extend(native_limitations.into_iter().map(|message| message.render()));
    if !read_complete {
        limitations.push(t!("view.wait_counters.limit.read"));
    }
    if entries_limited {
        limitations.push(t!("view.wait_counters.limit.presentation"));
    }
    Ok(WaitCounterReport {
        context: read.context().cloned(),
        sources,
        read_complete,
        native_rows,
        observed_rows: observations.len() as u32,
        presented_rows: entries.len() as u32,
        entries_limited,
        title: REPORT_TITLE.display(),
        summary: if partial {
            t!("view.wait_counters.summary.partial")
        } else if observations.is_empty() {
            t!("view.wait_counters.summary.empty")
        } else {
            t!(
                "view.wait_counters.summary.observed",
                native = format::digits(native_rows.to_string()),
                observed = format::digits(observations.len().to_string()),
                presented = format::digits(entries.len().to_string())
            )
        },
        limitations,
        entries,
    })
}

fn entry(row: &WaitCounterObservation) -> WaitCounterEntry {
    let resource = row.resource_wait_time_ms();
    let issues = if resource.is_none() { vec![WaitCounterIssue::SignalExceedsTotal] } else { Vec::new() };
    let mut explanation = t!("view.wait_counters.entry.explanation");
    if let Some(mechanism) = row.mechanism {
        explanation.push(' ');
        explanation.push_str(&t!("view.waits.mechanisms", mechanisms = mechanism.label()));
    }
    if !issues.is_empty() {
        explanation.push(' ');
        explanation.push_str(&t!("view.wait_counters.issue.signal_exceeds_total"));
    }
    let number = |key, label, value: &str| Metric::text(label, format::digits(value.to_owned())).keyed(key);
    let mut metrics = vec![
        number("view.wait_counters.metric.tasks", t!("view.wait_counters.metric.tasks"), &row.waiting_tasks_count),
        number("view.wait_counters.metric.total", t!("view.wait_counters.metric.total"), &row.wait_time_ms),
        number("view.wait_counters.metric.signal", t!("view.wait_counters.metric.signal"), &row.signal_wait_time_ms),
        number("view.wait_counters.metric.maximum", t!("view.wait_counters.metric.maximum"), &row.max_wait_time_ms),
        Metric::text(
            t!("view.wait_counters.metric.resource"),
            resource
                .as_deref()
                .map(|value| format::digits(value.to_owned()))
                .unwrap_or_else(|| t!("view.wait_counters.unknown")),
        )
        .keyed("view.wait_counters.metric.resource"),
        Metric::text(t!("view.wait_counters.metric.scope"), scope(row.scope)).keyed("view.wait_counters.metric.scope"),
    ];
    metrics.push(
        Metric::text(
            t!("view.wait_counters.metric.reset"),
            match &row.reset {
                ResetMarker::At(at) | ResetMarker::Generation(at) => at.clone(),
                ResetMarker::Unknown => t!("view.wait_counters.unknown"),
            },
        )
        .keyed("view.wait_counters.metric.reset"),
    );
    WaitCounterEntry {
        observation: row.clone(),
        resource_wait_time_ms: resource,
        issues,
        title: row.wait_type.clone(),
        explanation,
        metrics,
    }
}

fn scope(scope: MeasurementScope) -> String {
    match scope {
        MeasurementScope::Database => t!("view.wait_counters.scope.database"),
        MeasurementScope::Pool => t!("view.wait_counters.scope.pool"),
        MeasurementScope::Node => t!("view.wait_counters.scope.node"),
        MeasurementScope::Cluster => t!("view.wait_counters.scope.cluster"),
        MeasurementScope::Server => t!("view.wait_counters.scope.server"),
        MeasurementScope::Session => t!("view.wait_counters.scope.session"),
        MeasurementScope::File => t!("view.wait_counters.scope.file"),
        MeasurementScope::Unknown => t!("view.wait_counters.unknown"),
    }
}
fn outcome(source: &StateSourceCoverage, read_complete: bool) -> Result<SourceOutcome> {
    let readable = matches!(source.state, SourceState::Collected | SourceState::Empty | SourceState::Partial);
    // The checked population proves source cardinality whenever all original bodies are present.
    let missing = readable && !read_complete;
    let reason = if missing {
        Some(culprit_model::message!("view.wait_counters.limit.read"))
    } else {
        source.failure_message(|_| culprit_model::message!("view.wait_counters.source.unavailable")).or_else(|| {
            (source.state == SourceState::Partial).then(|| culprit_model::message!("view.wait_counters.source.partial"))
        })
    };
    Ok(SourceOutcome {
        source: source.source_id()?,
        state: if missing { SourceState::Partial } else { source.state },
        reason: reason.map(culprit_model::LocalizedText::new),
    })
}
