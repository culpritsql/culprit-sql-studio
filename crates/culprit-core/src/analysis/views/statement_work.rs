//! Native statement points describe exact recorded work and outcomes, without an inferred interval or cause.
use super::temporary_work;
use crate::telemetry::StatementCounterEvidence as _;
use crate::{StatementWorkEntry, StatementWorkReport, telemetry::StatementCounterSnapshot};
use culprit_model::coverage::SourceState;
use culprit_model::{Error, Metric, Result, format, key, locate_error, t};

pub(crate) const REPORT_TITLE: culprit_model::i18n::CatalogKey<'static> =
    culprit_model::catalog_key!("view.statement_work.title");

pub fn explain_in(
    snapshot: &StatementCounterSnapshot,
    read_complete: bool,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<StatementWorkReport> {
    explain_with(snapshot, read_complete, engine)
}

fn explain_with(
    snapshot: &StatementCounterSnapshot,
    read_complete: bool,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<StatementWorkReport> {
    if !snapshot.is_valid_read(read_complete) {
        return Err(locate_error!(invalid()));
    }
    let id = snapshot
        .context
        .as_ref()
        .map(|context| {
            let id = context.target.engine();
            engine.require_owner(id)?;
            Ok::<_, culprit_model::error::Error>(engine.resolved())
        })
        .transpose()?;
    let mut entries = Vec::with_capacity(snapshot.observations.len());
    for observation in &snapshot.observations {
        let crate::ObservationBody::StatementCounters(sample) = &observation.body else {
            return Err(locate_error!(invalid()));
        };
        let work = crate::telemetry::statement_temporary_work(sample, &observation.source)
            .map_err(|_| locate_error!(invalid()))?;
        let work = work
            .iter()
            .map(|work| {
                temporary_work::evidence(work).map(temporary_work::explain).ok_or_else(|| locate_error!(invalid()))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut outcomes = sample.outcomes().map_err(|_| locate_error!(invalid()))?;
        outcomes.retries = id.and_then(|id| crate::native_spec(id).statement_retries(&observation.source, sample));
        entries.push(StatementWorkEntry {
            source: observation.source.to_string(),
            observation_key: observation.key.clone(),
            identity: sample.identity.clone(),
            scope: sample.scope,
            observed_at: sample.observed_at.clone(),
            reset: sample.reset.clone(),
            work,
            outcome_metrics: outcome_metrics(&outcomes),
            outcomes,
        });
    }
    entries.sort_by(|left, right| left.observation_key.cmp(&right.observation_key));
    let mut limitations = vec![
        t!("view.statement_work.limit.point"),
        t!("view.statement_work.limit.reset"),
        t!("view.statement_work.limit.identity"),
    ];
    if snapshot.context.is_none() {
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
    let missing = !read_complete || snapshot.observations.len() != snapshot.coverage.records as usize;
    let state = if missing
        && matches!(snapshot.coverage.state, SourceState::Collected | SourceState::Empty | SourceState::Partial)
    {
        SourceState::Partial
    } else {
        snapshot.coverage.state
    };
    if missing {
        limitations.push(t!("view.statement_work.limit.read"));
    }
    match state {
        SourceState::Partial => limitations.push(t!("view.statement_work.limit.source_partial")),
        SourceState::Unavailable | SourceState::NotApplicable => {
            limitations.push(t!("view.statement_work.limit.source_unavailable"))
        }
        SourceState::Collected | SourceState::Empty => {}
    }
    Ok(StatementWorkReport {
        source: snapshot.source.clone(),
        context: snapshot.context.clone(),
        source_state: Some(state),
        source_reason: snapshot
            .coverage
            .error_code
            .map(|_| culprit_model::message!("view.statement_work.source_error").into()),
        title: culprit_model::i18n::ReportText::title(REPORT_TITLE),
        summary: if entries.is_empty() {
            t!("view.statement_work.summary.empty")
        } else {
            t!("view.statement_work.summary.observed", n = entries.len(), count = format::count(entries.len() as f64))
        },
        limitations,
        entries,
    })
}

fn outcome_metrics(outcomes: &crate::StatementOutcomeCounts) -> Vec<Metric> {
    let retries = outcomes.retries.as_ref();
    [
        (key!("view.statement_work.outcome.errors"), outcomes.errors.as_ref()),
        (key!("view.statement_work.outcome.warnings"), outcomes.warnings.as_ref()),
        (key!("view.statement_work.outcome.retries"), retries.and_then(|r| r.total.as_ref())),
        (key!("view.statement_work.outcome.conflicts"), retries.and_then(|r| r.conflicts.as_ref())),
        (key!("view.statement_work.outcome.read_restarts"), retries.and_then(|r| r.read_restarts.as_ref())),
    ]
    .into_iter()
    .filter_map(|(label, value)| Some(Metric::said_text(label, format::digits(value?.clone()))))
    .collect()
}

fn invalid() -> Error {
    Error::invalid(t!("view.statement_work.invalid"))
}

#[cfg(test)]
mod tests;
