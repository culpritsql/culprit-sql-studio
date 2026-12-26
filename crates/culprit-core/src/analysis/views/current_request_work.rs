//! Native event counters describe the selected request's work, without deriving spill cost or resource limits.

use crate::{
    facts::RequestWorkRules,
    telemetry::{CurrentRequestWorkSnapshot, FocusedRequestResult, current_request_work::accepts_read},
};
use culprit_model::StateSourceCoverage;
use culprit_model::{Error, Result, locate_error, t};
use culprit_protocol::NativeReadContext;
use culprit_protocol::{
    reports::current_request_work_report::CurrentRequestWorkReport, request_work::FocusedRequestRead,
};

pub fn explain(snapshot: &CurrentRequestWorkSnapshot, read_complete: bool) -> Result<CurrentRequestWorkReport> {
    if snapshot.source != snapshot.coverage.source {
        return Err(locate_error!(invalid()));
    }
    explain_read(snapshot.context.clone(), &snapshot.coverage, &snapshot.result, &snapshot.observations, read_complete)
}

pub(crate) fn explain_recorded(
    source: &crate::telemetry::CollectionDescription,
    rows: &[crate::Observation],
    read_complete: bool,
) -> Result<CurrentRequestWorkReport> {
    let Some((header, result)) = source.observation.current_request_work_result() else {
        return Err(locate_error!(invalid()));
    };
    let [coverage] = header.sources.as_slice() else { return Err(locate_error!(invalid())) };
    explain_read(source.snapshot_read_context()?, coverage, result, rows, read_complete)
}

fn explain_read(
    context: NativeReadContext,
    coverage: &StateSourceCoverage,
    result: &FocusedRequestResult,
    rows: &[crate::Observation],
    read_complete: bool,
) -> Result<CurrentRequestWorkReport> {
    if !accepts_read(&context, coverage, result, rows, read_complete) {
        return Err(locate_error!(invalid()));
    }
    let rules = RequestWorkRules::of(&context.target.engine()).ok_or_else(|| locate_error!(invalid()))?;
    let observations = rows.iter().map(|row| row.request_work_entry(&context)).collect::<Result<_>>()?;
    culprit_checks::views::current_request_work::report(
        FocusedRequestRead { context, coverage: coverage.clone(), outcome: result.outcome(), observations },
        read_complete,
        rules.guidance(rows),
    )
}

fn invalid() -> Error {
    Error::invalid(t!("view.current_request_work.invalid"))
}

#[cfg(test)]
mod tests;
