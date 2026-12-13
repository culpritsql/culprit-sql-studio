//! Native event counters describe the selected request's work, without deriving spill cost or resource limits.

use crate::telemetry::CurrentRequestWorkSnapshot;
use culprit_model::{Error, Result, locate_error, t};
use culprit_protocol::{
    reports::current_request_work_report::CurrentRequestWorkReport, request_work::FocusedRequestRead,
};

pub fn explain(snapshot: &CurrentRequestWorkSnapshot, read_complete: bool) -> Result<CurrentRequestWorkReport> {
    if !snapshot.is_valid_read(read_complete) {
        return Err(locate_error!(Error::invalid(t!("view.current_request_work.invalid"))));
    }
    let observations =
        snapshot.observations.iter().map(|row| row.request_work_entry(&snapshot.context)).collect::<Result<_>>()?;
    Ok(culprit_checks::views::current_request_work::report(
        FocusedRequestRead {
            context: snapshot.context.clone(),
            coverage: snapshot.coverage.clone(),
            outcome: snapshot.result.outcome(),
            observations,
        },
        read_complete,
        snapshot.profile.guidance(&snapshot.observations),
    ))
}

#[cfg(test)]
mod tests;
