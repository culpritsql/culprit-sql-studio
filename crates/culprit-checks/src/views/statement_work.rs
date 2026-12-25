//! A statement point describes recorded work and outcomes without an inferred interval or cause.
use crate::temporary_work_evidence;
use culprit_model::{
    Error, Metric, Result, SourceState, format, key, locate_error,
    reports::statement_outcomes::StatementOutcomeCounts,
    runtime_measurement::{RuntimeMetricKey, StatementCounter},
    t,
};
use culprit_protocol::{
    StatementCounterRead, StatementPoint,
    reports::statement_work_report::{StatementWorkEntry, StatementWorkReport},
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.statement_work.title"));

pub fn explain<Retries>(
    read: &StatementCounterRead<'_>,
    native_retries: impl Fn(&StatementPoint<'_>) -> Option<(Retries, Vec<Metric>)>,
) -> Result<StatementWorkReport<Retries>> {
    let mut entries = Vec::with_capacity(read.points().len());
    for point in read.points() {
        let (retries, native_metrics) = match native_retries(point) {
            Some((counts, metrics)) => (Some(counts), metrics),
            None => (None, Vec::new()),
        };
        let (temporary, outcomes) = point.measurements(retries).map_err(|_| locate_error!(invalid()))?;
        let work = temporary
            .iter()
            .map(|work| temporary_work_evidence::explain(work).ok_or_else(|| locate_error!(invalid())))
            .collect::<Result<Vec<_>>>()?;
        let sample = point.sample();
        let mut outcome_metrics = outcome_metrics(&outcomes);
        outcome_metrics.extend(native_metrics);
        entries.push(StatementWorkEntry {
            source: read.coverage().source.clone(),
            observation_key: point.key().to_owned(),
            identity: sample.identity.clone(),
            scope: sample.scope,
            observed_at: sample.observed_at.clone(),
            reset: sample.reset.clone(),
            work,
            outcome_metrics,
            outcomes,
        });
    }
    entries.sort_by(|left, right| left.observation_key.cmp(&right.observation_key));
    Ok(report(read, entries))
}

/// The statements that a server counted and a read doesn't list.
struct LeftOut {
    statements: u32,
    all: u32,
    /// Their part of the time that all statements took. None if a statement has no time.
    time: Option<f64>,
}

impl LeftOut {
    fn of(read: &StatementCounterRead<'_>) -> Option<Self> {
        let population = read.population()?;
        let all = population.statements;
        let statements = all.checked_sub(u32::try_from(read.points().len()).ok()?).filter(|missing| *missing > 0)?;
        let time = |totals: &[StatementCounter]| {
            totals.iter().find(|counter| counter.key == RuntimeMetricKey::Duration)?.total.exact_real()
        };
        let listed: Option<f64> = read.points().iter().map(|point| time(&point.sample().totals)).sum();
        let whole = time(&population.totals).filter(|whole| *whole > 0.0);
        // The server counts on between the two reads, so the listed ones can have a little more than all had before.
        let time = whole.zip(listed).map(|(whole, listed)| (1.0 - listed / whole).max(0.0));
        Some(Self { statements, all, time })
    }
}

fn report<Retries>(
    read: &StatementCounterRead<'_>,
    entries: Vec<StatementWorkEntry<Retries>>,
) -> StatementWorkReport<Retries> {
    let mut limitations = vec![
        t!("view.statement_work.limit.point"),
        t!("view.statement_work.limit.reset"),
        t!("view.statement_work.limit.identity"),
    ];
    if read.context().is_none() {
        limitations.push(t!("view.statement_work.limit.source_unknown"));
    }
    if entries.iter().any(|entry| entry.scope == culprit_model::MeasurementScope::Node) {
        limitations.push(t!("view.statement_work.limit.node"));
    }
    if entries.iter().any(|entry| entry.work.is_empty()) {
        limitations.push(t!("view.statement_work.limit.unmeasured"));
    }
    if entries.iter().any(|entry| entry.outcomes.errors.is_some() || entry.outcomes.warnings.is_some()) {
        limitations.push(t!("view.statement_work.limit.outcomes"));
    }
    if entries.iter().any(|entry| entry.outcomes.retries.is_some()) {
        limitations.push(t!("view.statement_work.limit.retries"));
    }
    let missing = !read.read_complete();
    let state = if missing
        && matches!(read.coverage().state, SourceState::Collected | SourceState::Empty | SourceState::Partial)
    {
        SourceState::Partial
    } else {
        read.coverage().state
    };
    if missing {
        limitations.push(t!("view.statement_work.limit.read"));
    }
    if let Some(LeftOut { statements, all, time }) = LeftOut::of(read) {
        // A rounded count could say that all of them are missing.
        let (n, all) = (format::digits(statements.to_string()), format::digits(all.to_string()));
        limitations.push(match time {
            Some(share) => {
                t!("view.statement_work.limit.left_out", missing = n, all = all, share = format::percent(share))
            }
            None => t!("view.statement_work.limit.left_out_unmeasured", missing = n, all = all),
        });
    }
    match state {
        SourceState::Partial => limitations.push(t!("view.statement_work.limit.source_partial")),
        SourceState::Unavailable | SourceState::NotApplicable => {
            limitations.push(t!("view.statement_work.limit.source_unavailable"))
        }
        SourceState::Collected | SourceState::Empty => {}
    }
    StatementWorkReport {
        source: read.coverage().source.clone(),
        context: read.context().cloned().map(Box::new),
        source_state: Some(state),
        source_reason: read
            .coverage()
            .error_code
            .map(|_| culprit_model::message!("view.statement_work.source_error").into()),
        title: REPORT_TITLE.display(),
        summary: if entries.is_empty() {
            t!("view.statement_work.summary.empty")
        } else {
            t!("view.statement_work.summary.observed", n = entries.len(), count = format::count(entries.len() as f64))
        },
        limitations,
        entries,
    }
}

fn outcome_metrics<Retries>(outcomes: &StatementOutcomeCounts<Retries>) -> Vec<Metric> {
    [
        (key!("view.statement_work.outcome.errors"), outcomes.errors.as_ref()),
        (key!("view.statement_work.outcome.warnings"), outcomes.warnings.as_ref()),
    ]
    .into_iter()
    .filter_map(|(label, value)| Some(Metric::said_text(label, format::digits(value?.to_string()))))
    .collect()
}

fn invalid() -> Error {
    Error::invalid(t!("view.statement_work.invalid"))
}

#[cfg(test)]
mod tests;
